"""Check FAKE AI-infrastructure configs (serving, MLOps, GPU cluster, platform) before they ship.

    python serving_config_check.py fixtures/vulnerable            # a directory of *.json files
    python serving_config_check.py fixtures/hardened --lane 2     # only the serving lane
    python serving_config_check.py fixtures/vulnerable --fail-on CRITICAL --disable AIINF-026

The fixtures are SIMPLIFIED, illustrative stand-ins for real objects (a KServe InferenceService,
a vLLM or Triton server, an MLflow server, a Kueue ClusterQueue, an RDMA network attachment...).
Field names are chosen to be readable, not to match any product's schema exactly: real field
names and defaults change between versions, so verify them in your product's documentation.

Every resource is a dict: {"kind": ..., "name": ..., "spec": {...}}. Files are parsed with
json.loads: data only, never code. Rules are grouped by the five "lanes" of AI infrastructure:

    lane 1  model deployment         AIINF-001 ... 005
    lane 2  serving and inference    AIINF-010 ... 017   (017: token-length side channel on streamed output)
    lane 3  MLOps platform           AIINF-020 ... 029   (028, 029: Apache Airflow-style orchestrator)
    lane 4  GPU and AI cluster       AIINF-030 ... 039   (035 ... 039: GPU sharing modes and the scheduler)
    lane 5  platform engineering     AIINF-040 ... 042
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

SEVERITY = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
LANES = {
    1: "Model deployment",
    2: "Serving and inference",
    3: "MLOps platform",
    4: "GPU and AI cluster",
    5: "Platform engineering for AI",
}
KINDS = {"InferenceService", "LLMServer", "TritonServer", "ModelRegistry", "MLflowServer", "Notebook",
         "Pipeline", "FeatureStore", "GPUNodePool", "GPUOperator", "ClusterQueue", "RDMANetwork",
         "GoldenPathTemplate", "PriorityClass", "AirflowDeployment"}
SERVING_KINDS = ("InferenceService", "LLMServer", "TritonServer")

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
HF_REVISION = re.compile(r"[?&]revision=[0-9a-f]{40}$")       # a full commit hash, not "main"
UNSAFE_FORMATS = {"pickle", "pkl", "pt", "pth", "bin", "joblib"}  # can run code when loaded
SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|CREDENTIAL)", re.I)
PUBLIC = {"public", "internet", "all-namespaces"}
MGMT_PORT_ROLES = {"metrics", "management", "admin", "model-repository"}
REQUIRED_LIMITS = ("max_model_len", "max_output_tokens", "max_num_seqs", "max_request_bytes")
GOLDEN_PATH_DEFAULTS = ("auth", "rate_limit", "signed_model", "security_evals", "redacted_telemetry",
                        "behind_gateway")
WIDE_PRINCIPALS = {"*", "all-users", "all-authenticated"}
UNTRUSTED_POOL_WORKLOADS = {"notebook", "research", "third-party-model-eval", "training-untrusted"}
PATCH_SLA_DAYS = 30

# The four ways to share one GPU (README §2.5, "Four ways to share a GPU"). Only the modes listed as
# isolating may carry more than one trust domain; anything not in this table is treated as no isolation.
SHARING_MODES = {
    "exclusive":    "whole GPU per pod: isolates trust domains",
    "mig":          "hardware partitions with their own memory, cache and compute: isolates within NVIDIA's documented limits",
    "vgpu":         "virtual machines through a hypervisor and vGPU manager: depends on the profile and the host's patch level",
    "mps":          "one MPS server, clients run at the same time: limited error containment, one trust domain only",
    "time-slicing": "turns on one GPU: no memory limits or fault isolation, one trust domain only",
}
CROSS_DOMAIN_SHARING = {"exclusive", "mig", "vgpu"}   # vgpu: only with a MIG-backed profile and a patched host
HIGH_PRIORITY_VALUE = 100_000                          # lab threshold: classes at or above this can preempt "normal" work
GPU_SCRUB_METHODS = {"gpu-reset", "mig-reconfigure", "node-reimage", "vm-reprovision"}
STREAM_PADDING = {"random", "bucket"}                  # hides per-token sizes in streamed chunks (README §2.5)
DEV_ONLY_AUTH = {"none", "simple"}                     # Airflow's Simple Auth Manager is for development and testing
LITERAL_CONN_SECRET = re.compile(r"://[^:/@\s]+:[^@\s]+@")   # user:password@ inside a connection URI


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    lane: int
    obj: str       # Kind/name
    message: str


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    lane: int
    title: str
    fn: Callable[["Inventory"], Iterator[tuple[str, str]]]


RULES: dict[str, Rule] = {}


def rule(rule_id: str, severity: str, lane: int, title: str):
    def register(fn):
        RULES[rule_id] = Rule(rule_id, severity, lane, title, fn)
        return fn
    return register


class Inventory:
    """All resources from a set of fixture files."""

    def __init__(self, resources: list[dict]) -> None:
        unknown = sorted({r.get("kind", "?") for r in resources} - KINDS)
        if unknown:  # fail closed: a typo in a kind must not mean "nothing to check"
            raise ValueError(f"unknown resource kind(s): {unknown}")
        self.resources = resources

    def of(self, *kinds: str) -> list[dict]:
        return [r for r in self.resources if r["kind"] in kinds]


def ref(r: dict) -> str:
    return f"{r['kind']}/{r['name']}"


def spec(r: dict) -> dict:
    return r.get("spec") or {}


def trust_domains(tenants: list[dict]) -> set[str]:
    """Internal teams share one trust domain; every external customer is its own domain."""
    return {"internal" if t.get("trust") == "internal" else f"external:{t['name']}" for t in tenants}


def mixed_trust(tenants: list[dict]) -> bool:
    return len(trust_domains(tenants)) > 1


def model_of(r: dict) -> dict:
    return spec(r).get("model") or {}


# =========================================================================== lane 1: model deployment

@rule("AIINF-001", "HIGH", 1, "Model artifact not pinned by digest or commit")
def model_pinned(inv: Inventory):
    for r in inv.of(*SERVING_KINDS):
        uri = model_of(r).get("uri", "")
        if uri and not (DIGEST.search(uri) or HF_REVISION.search(uri)):
            yield ref(r), f"model '{uri}' can change under the same name (pin @sha256:... or revision=<commit>)"


@rule("AIINF-002", "HIGH", 1, "Model signature not verified before serving")
def model_signature(inv: Inventory):
    for r in inv.of(*SERVING_KINDS):
        if model_of(r) and model_of(r).get("verify_signature") is not True:
            yield ref(r), "weights are loaded without checking who signed them (admission or init-container check)"


@rule("AIINF-003", "HIGH", 1, "Model file format can execute code when loaded")
def model_format(inv: Inventory):
    for r in inv.of(*SERVING_KINDS):
        fmt = str(model_of(r).get("format", "")).lower()
        if fmt in UNSAFE_FORMATS:
            yield ref(r), f"format '{fmt}' is pickle-based: loading it can run code (use safetensors)"


@rule("AIINF-004", "CRITICAL", 1, "Model registry lets anyone promote to production")
def registry_rbac(inv: Inventory):
    for r in inv.of("ModelRegistry"):
        s = spec(r)
        promoters = set(s.get("promote_to_production") or [])
        if promoters & WIDE_PRINCIPALS or not promoters:
            yield ref(r), f"promote_to_production = {sorted(promoters) or 'unset'}: any user can ship any model"
        if s.get("require_approval") is not True:
            yield ref(r), "promotion needs no approval"
        elif s.get("approver_can_be_author") is not False:
            yield ref(r), "the person who registered the model can approve it (no separation of duties)"


@rule("AIINF-005", "HIGH", 1, "InferenceService exposed outside the cluster without auth")
def isvc_exposure(inv: Inventory):
    for r in inv.of("InferenceService"):
        s = spec(r)
        if s.get("visibility") != "cluster-local" and not (s.get("auth") or {}).get("enabled"):
            yield ref(r), f"visibility '{s.get('visibility', 'default')}' with no auth: a free, public model API"


# =========================================================================== lane 2: serving and inference

@rule("AIINF-010", "CRITICAL", 2, "Inference API has no authentication")
def server_auth(inv: Inventory):
    for r in inv.of("LLMServer", "TritonServer"):
        if spec(r).get("auth", "none") == "none":
            yield ref(r), "OpenAI-compatible or HTTP/gRPC API answers anyone who can reach the port"


@rule("AIINF-011", "HIGH", 2, "Metrics or management endpoint exposed")
def mgmt_endpoints(inv: Inventory):
    for r in inv.of("LLMServer", "TritonServer"):
        s = spec(r)
        for p in s.get("ports") or []:
            if p.get("role") in MGMT_PORT_ROLES and p.get("exposure") in PUBLIC:
                yield ref(r), f"{p['role']} port {p.get('port')} is open to '{p['exposure']}' (only monitoring may scrape)"
        if s.get("model_control_mode") == "explicit" and "model-repository" not in (s.get("restricted_apis") or []):
            yield ref(r), "model load/unload API is enabled and unrestricted: a caller can swap or unload models"


@rule("AIINF-012", "MEDIUM", 2, "No request size or token limits")
def request_limits(inv: Inventory):
    for r in inv.of("LLMServer"):
        limits = spec(r).get("limits") or {}
        missing = [k for k in REQUIRED_LIMITS if not limits.get(k)]
        if missing:
            yield ref(r), f"missing {missing}: one request can hold a GPU or fill the KV cache"


@rule("AIINF-013", "HIGH", 2, "Prefix / KV cache shared across tenants")
def prefix_cache(inv: Inventory):
    for r in inv.of("LLMServer"):
        s = spec(r)
        if s.get("enable_prefix_caching") and mixed_trust(s.get("tenants") or []) \
                and s.get("cache_isolation") != "per_tenant":
            yield ref(r), "cache hits are shared between trust domains: timing can reveal other tenants' prompts"


@rule("AIINF-014", "MEDIUM", 2, "One engine batches requests from different trust domains")
def mixed_batching(inv: Inventory):
    for r in inv.of("LLMServer", "TritonServer"):
        domains = trust_domains(spec(r).get("tenants") or [])
        if len(domains) > 1:
            yield ref(r), f"{len(domains)} trust domains share batches, GPU memory, logs and failures (one engine per domain)"


@rule("AIINF-015", "HIGH", 2, "Autoscaler has no upper bound")
def autoscaler_bound(inv: Inventory):
    for r in inv.of("InferenceService", "LLMServer"):
        auto = spec(r).get("autoscaling")
        if auto is not None and not auto.get("max_replicas"):
            yield ref(r), "no max_replicas: an attacker's token flood becomes your GPU bill"


@rule("AIINF-016", "HIGH", 2, "No per-tenant rate limit or token quota")
def rate_limits(inv: Inventory):
    for r in inv.of("InferenceService", "LLMServer"):
        rl = spec(r).get("rate_limit") or {}
        if not rl.get("per_tenant_tokens_per_min") or not rl.get("per_tenant_requests_per_min"):
            yield ref(r), "no per-tenant request and token limits: one key can take all capacity"


@rule("AIINF-017", "MEDIUM", 2, "Streamed output to external clients leaks token lengths")
def stream_side_channel(inv: Inventory):
    for r in inv.of("LLMServer"):
        s = spec(r)
        stream = s.get("streaming") or {}
        external = any(t.get("trust") != "internal" for t in s.get("tenants") or [])
        if stream.get("enabled") and external and stream.get("padding") not in STREAM_PADDING:
            yield ref(r), (f"streams {stream.get('tokens_per_chunk', 1)} token(s) per chunk with padding="
                           f"{stream.get('padding')!r}: an observer of the encrypted traffic can read token lengths "
                           "and infer the topic or text (pad chunks, or batch tokens and pad; see README §2.5)")


# =========================================================================== lane 3: MLOps platform

@rule("AIINF-020", "CRITICAL", 3, "MLflow tracking server without authentication")
def mlflow_auth(inv: Inventory):
    for r in inv.of("MLflowServer"):
        s = spec(r)
        if s.get("auth", "none") == "none":
            where = "; this one is reachable from the internet" if s.get("exposure") in PUBLIC else ""
            yield ref(r), f"anyone who reaches it can read runs, params and artifacts and register models{where}"


@rule("AIINF-021", "HIGH", 3, "Artifact store public or writable by everyone")
def artifact_store(inv: Inventory):
    for r in inv.of("MLflowServer"):
        store = spec(r).get("artifact_store") or {}
        if store.get("public_read"):
            yield ref(r), f"artifact store {store.get('uri')} is publicly readable (model theft)"
        if set(store.get("write_principals") or []) & WIDE_PRINCIPALS:
            yield ref(r), "anyone can overwrite model artifacts (model swap)"


@rule("AIINF-022", "HIGH", 3, "Notebook server exposed or unauthenticated")
def notebooks(inv: Inventory):
    for r in inv.of("Notebook"):
        s = spec(r)
        if s.get("token_auth") is not True:
            yield ref(r), "no token or SSO: an open notebook is a remote shell"
        if s.get("exposure") in PUBLIC:
            yield ref(r), "reachable from the internet"


@rule("AIINF-023", "CRITICAL", 3, "Secret value written in a pipeline definition")
def pipeline_secrets(inv: Inventory):
    for r in inv.of("Pipeline"):
        for step in spec(r).get("steps") or []:
            for name, value in (step.get("env") or {}).items():
                if SECRET_NAME.search(name) and isinstance(value, str):
                    yield ref(r), f"step '{step['name']}' env {name} is a literal (use a secret reference)"


@rule("AIINF-024", "HIGH", 3, "Untrusted-input step shares identity with a privileged step")
def step_isolation(inv: Inventory):
    for r in inv.of("Pipeline"):
        steps = spec(r).get("steps") or []
        privileged_sas = {s.get("service_account") for s in steps
                          if s.get("can_write_registry") or s.get("can_deploy")}
        for s in steps:
            if not s.get("untrusted_input"):
                continue
            if s.get("can_write_registry") or s.get("can_deploy"):
                yield ref(r), f"step '{s['name']}' handles untrusted input and can write the registry or deploy"
            elif s.get("service_account") in privileged_sas:
                yield ref(r), (f"step '{s['name']}' handles untrusted input with service account "
                               f"'{s.get('service_account')}', which a privileged step also uses")


@rule("AIINF-025", "HIGH", 3, "Feature store holds sensitive features with no access policy")
def feature_store(inv: Inventory):
    for r in inv.of("FeatureStore"):
        s = spec(r)
        sensitive = [f["name"] for f in s.get("features") or [] if f.get("sensitive")]
        policy = s.get("access_policy") or {}
        if sensitive and (not policy or set(policy.get("read") or []) & WIDE_PRINCIPALS):
            yield ref(r), f"sensitive features {sensitive} readable without a policy (it is a customer database)"
        if (s.get("online_store") or {}).get("exposure") in PUBLIC:
            yield ref(r), "online store endpoint is public"


@rule("AIINF-026", "MEDIUM", 3, "Registered model has no lineage")
def lineage(inv: Inventory):
    for r in inv.of("ModelRegistry"):
        for m in spec(r).get("models") or []:
            missing = [k for k in ("training_run_id", "dataset_digest", "code_commit") if not m.get(k)]
            if missing:
                yield ref(r), f"model '{m['name']}' v{m.get('version')} has no {missing}: you cannot trace a poisoned model"



@rule("AIINF-027", "LOW", 3, "GPU notebook has no idle culling")
def notebook_idle_culling(inv: Inventory):
    for r in inv.of("Notebook"):
        s = spec(r)
        gpus = s.get("gpus") or 0
        if gpus > 0 and not s.get("idle_cull_minutes"):
            yield ref(r), (f"holds {gpus} GPU(s) while nobody uses it: no idle culling (a cost and availability "
                           "control; keep work on persistent storage, cull after a set idle time)")


@rule("AIINF-028", "CRITICAL", 3, "Airflow DAG code or providers can change without review")
def airflow_dag_code(inv: Inventory):
    """In Airflow, DAG authors run arbitrary code on workers (and DAG parsing) and can read the connections
    their tasks use: whoever can change a DAG file or a provider package can run code there."""
    for r in inv.of("AirflowDeployment"):
        s = spec(r)
        src = s.get("dag_source") or {}
        if set(src.get("writable_by") or []) & WIDE_PRINCIPALS:
            yield ref(r), (f"DAG folder {src.get('path') or src.get('repo')} is writable by "
                           f"{sorted(set(src['writable_by']) & WIDE_PRINCIPALS)}: anyone there runs code on every "
                           "worker and reaches its connections")
        if src.get("review_required") is not True or (src.get("type") == "git-sync"
                                                      and src.get("branch_protected") is not True):
            yield ref(r), (f"DAG source '{src.get('type')}' has no enforced review (protected branch + review, "
                           "git-sync only from it)")
        if s.get("executor") == "LocalExecutor" and len(s.get("dag_authors") or []) > 1:
            yield ref(r), ("LocalExecutor with several DAG-author teams: their code runs next to the scheduler "
                           "(separate workers: Celery or Kubernetes executor; verify for your version)")
        prov = s.get("providers") or {}
        if prov.get("pinned") is not True or not prov.get("constraints_file"):
            yield ref(r), "provider packages not pinned to a constraints file: an upstream release changes running code"
        if prov.get("community_unreviewed"):
            yield ref(r), (f"unreviewed third-party providers {prov['community_unreviewed']}: they run inside "
                           "Airflow components and are outside the Apache release process")


@rule("AIINF-029", "HIGH", 3, "Airflow UI/API or connection secrets not protected")
def airflow_ui_and_secrets(inv: Inventory):
    for r in inv.of("AirflowDeployment"):
        s = spec(r)
        api = s.get("api_server") or {}
        if api.get("auth_manager", "none") in DEV_ONLY_AUTH:
            yield ref(r), (f"auth manager '{api.get('auth_manager', 'none')}': the Simple Auth Manager is for "
                           "development and testing only (use SSO through a production auth manager)")
        if api.get("exposure") in PUBLIC:
            yield ref(r), "UI / API is reachable from the internet (private endpoint behind SSO)"
        if api.get("expose_config"):
            yield ref(r), "configuration is exposed in the UI (turn expose_config off; verify the section name)"
        sec = s.get("secrets") or {}
        if sec.get("fernet_key_set") is not True:
            yield ref(r), "no Fernet key: connections and variables are stored unencrypted in the metadata database"
        literal = sorted(k for k, v in (sec.get("connections_in_env") or {}).items()
                         if isinstance(v, str) and LITERAL_CONN_SECRET.search(v))
        if literal:
            yield ref(r), (f"literal credentials in {literal}: visible in the deployment manifest and to any DAG "
                           "that reads the environment (use a secrets backend)")
        if not sec.get("backend") and not literal:
            yield ref(r), "no secrets backend: every connection secret lives in the metadata database"
        if s.get("worker_db_access"):
            yield ref(r), ("workers hold metadata-database credentials: any task can read every connection "
                           "(Airflow 3 workers can use the Task Execution API without database credentials; verify)")


# =========================================================================== lane 4: GPU and AI cluster

@rule("AIINF-030", "HIGH", 4, "GPU time-slicing shared across trust domains")
def time_slicing(inv: Inventory):
    for r in inv.of("GPUNodePool"):
        s = spec(r)
        if s.get("sharing") == "time-slicing" and mixed_trust(s.get("tenants") or []):
            yield ref(r), "time-slicing has no memory or fault isolation between pods (MIG or whole GPUs per domain)"


@rule("AIINF-031", "HIGH", 4, "Production GPU pool shared with untrusted work, or untainted")
def pool_separation(inv: Inventory):
    for r in inv.of("GPUNodePool"):
        s = spec(r)
        workloads = set(s.get("workloads") or [])
        if "production-inference" in workloads and workloads & UNTRUSTED_POOL_WORKLOADS:
            yield ref(r), f"production inference shares nodes with {sorted(workloads & UNTRUSTED_POOL_WORKLOADS)}"
        if not s.get("taint"):
            yield ref(r), "no taint: any pod can land on expensive GPU nodes"


@rule("AIINF-032", "HIGH", 4, "GPU Operator stack not contained or not patched")
def gpu_operator(inv: Inventory):
    for r in inv.of("GPUOperator"):
        s = spec(r)
        if s.get("tenant_workloads_in_operator_namespace"):
            yield ref(r), f"tenants can run pods in '{s.get('namespace')}', where privileged driver pods live"
        if s.get("tenant_rbac_on_operator_namespace"):
            yield ref(r), "tenant roles can edit the operator's namespace (ClusterPolicy, DaemonSets)"
        if (s.get("toolkit_patch_age_days") or 0) > PATCH_SLA_DAYS:
            yield ref(r), (f"driver / container toolkit last patched {s['toolkit_patch_age_days']} days ago "
                           f"(SLA {PATCH_SLA_DAYS}); toolkit bugs have allowed container escape")


def gpu_quotas(queue: dict) -> list[tuple[str, dict]]:
    """(flavor name, nvidia.com/gpu quota entry) for every flavor of a ClusterQueue."""
    return [(f.get("name"), res) for g in spec(queue).get("resourceGroups") or [] for f in g.get("flavors") or []
            for res in f.get("resources") or [] if res.get("name") == "nvidia.com/gpu"]


def queue_domain(queue: dict) -> str:
    """A queue with no tenant is an internal team's queue; each external tenant is its own domain."""
    tenant = spec(queue).get("tenant") or {}
    return trust_domains([tenant]).pop() if tenant.get("name") else "internal"


@rule("AIINF-033", "HIGH", 4, "Kueue ClusterQueue does not bound GPU use")
def kueue_quota(inv: Inventory):
    queues = inv.of("ClusterQueue")
    for r in queues:
        s = spec(r)
        fleet = s.get("fleet_gpus")
        gpu = gpu_quotas(r)
        if not gpu:
            yield ref(r), "nvidia.com/gpu is not a covered resource: GPU jobs are not bounded by this queue"
        for _, res in gpu:
            quota = res.get("nominalQuota")
            if quota is None or (fleet and quota >= fleet):
                yield ref(r), f"nominalQuota {quota} for nvidia.com/gpu (fleet {fleet}): one team can queue the whole fleet"
            if s.get("cohort") and res.get("borrowingLimit") is None:
                yield ref(r), f"in cohort '{s['cohort']}' with no borrowingLimit: it can borrow every idle GPU"
        # An external tenant that may borrow a GPU flavor which other trust domains' queues hold in the same
        # cohort gets their capacity, and its pods run on their flavor's nodes (verify Kueue semantics).
        if not s.get("cohort") or queue_domain(r) == "internal":
            continue
        others = {flavor for q in queues if q is not r and spec(q).get("cohort") == s["cohort"]
                  and queue_domain(q) != queue_domain(r) for flavor, _ in gpu_quotas(q)}
        for flavor, res in gpu:
            if flavor in others and res.get("borrowingLimit") != 0:
                yield ref(r), (f"external tenant can borrow '{flavor}' GPUs from other trust domains in cohort "
                               f"'{s['cohort']}' (borrowingLimit {res.get('borrowingLimit')}): its jobs run on their "
                               "nodes (borrowingLimit 0, its own flavor or its own cohort)")


@rule("AIINF-034", "HIGH", 4, "RDMA / InfiniBand fabric not segmented per tenant")
def rdma(inv: Inventory):
    for r in inv.of("RDMANetwork"):
        s = spec(r)
        iso = s.get("isolation") or {}
        if mixed_trust(s.get("tenants") or []) and not (iso.get("pkey_per_tenant") or iso.get("vlan_per_tenant")
                                                        or iso.get("dedicated_fabric")):
            yield ref(r), ("tenants share one RDMA segment; Kubernetes NetworkPolicy does not filter this "
                           "secondary network (use partition keys / VLANs per tenant)")



@rule("AIINF-035", "HIGH", 4, "GPU MPS or unknown sharing mode across trust domains")
def mps_sharing(inv: Inventory):
    for r in inv.of("GPUNodePool"):
        s = spec(r)
        mode = s.get("sharing")
        if not mixed_trust(s.get("tenants") or []):
            continue
        if mode == "mps":
            yield ref(r), ("MPS clients run at the same time through one shared server: separate address spaces (Volta "
                           "and later) but limited error containment, so a fatal fault in one client can take down the others "
                           "(MIG or whole GPUs between domains; verify current NVIDIA MPS docs)")
        elif mode not in SHARING_MODES:
            yield ref(r), f"unknown sharing mode {mode!r}: treated as no isolation between trust domains (fail closed)"


@rule("AIINF-036", "MEDIUM", 4, "vGPU host patch unknown, or time-sliced across domains")
def vgpu_host(inv: Inventory):
    for r in inv.of("GPUNodePool"):
        s = spec(r)
        if s.get("sharing") != "vgpu":
            continue
        v = s.get("vgpu") or {}
        age = v.get("host_patch_age_days")
        if age is None:
            yield ref(r), ("hypervisor and vGPU manager patch level unknown: VM isolation is only as good as the "
                           "host (track it against the vendor's security bulletins)")
        elif age > PATCH_SLA_DAYS:
            yield ref(r), f"hypervisor / vGPU manager last patched {age} days ago (SLA {PATCH_SLA_DAYS})"
        if v.get("profile_type") != "mig-backed" and mixed_trust(s.get("tenants") or []):
            yield ref(r), ("time-sliced vGPU profile shared by different trust domains: VMs take turns on the "
                           "same compute, so noisy neighbours and vGPU manager bugs cross domains (prefer "
                           "MIG-backed profiles where supported; verify)")


@rule("AIINF-037", "HIGH", 4, "High-priority PriorityClass usable by any namespace")
def priority_classes(inv: Inventory):
    for r in inv.of("PriorityClass"):
        s = spec(r)
        value = s.get("value") or 0
        if value < HIGH_PRIORITY_VALUE or s.get("preemptionPolicy", "PreemptLowerPriority") == "Never":
            continue
        allowed = set(s.get("admission_restricted_to") or [])
        if not allowed or allowed & WIDE_PRINCIPALS:
            yield ref(r), (f"value {value} preempts lower-priority pods and any namespace may use it: one team can "
                           "evict other teams' training jobs (restrict it by admission policy or a quota scope)")
        if s.get("globalDefault"):
            yield ref(r), "globalDefault: every pod with no class gets this preempting priority"


@rule("AIINF-038", "HIGH", 4, "Any namespace may tolerate a GPU pool's taint")
def pool_placement(inv: Inventory):
    for r in inv.of("GPUNodePool"):
        s = spec(r)
        if not s.get("taint"):
            continue                                      # an untainted pool is AIINF-031
        allowed = set((s.get("placement") or {}).get("toleration_admission") or [])
        if not allowed or allowed & WIDE_PRINCIPALS:
            yield ref(r), (f"nothing restricts who adds the toleration for '{s['taint']}': a tenant pod can "
                           "schedule onto this pool (admission policy on tolerations and node selectors)")


@rule("AIINF-039", "MEDIUM", 4, "GPU reused by another tenant without a memory scrub or reset")
def gpu_scrub(inv: Inventory):
    for r in inv.of("GPUNodePool"):
        s = spec(r)
        if s.get("reassigned_between_tenants") and s.get("scrub_on_reassign") not in GPU_SCRUB_METHODS:
            yield ref(r), (f"GPUs move between tenants with scrub_on_reassign={s.get('scrub_on_reassign')!r}: "
                           "do not assume the driver clears memory; reset or reprovision before reuse")


# =========================================================================== lane 5: platform engineering

@rule("AIINF-040", "HIGH", 5, "Model endpoint reachable without the AI gateway")
def gateway_bypass(inv: Inventory):
    for r in inv.of(*SERVING_KINDS):
        allowed = spec(r).get("ingress_from")
        if allowed != ["ai-gateway"]:
            yield ref(r), f"ingress_from = {allowed}: callers can skip auth, quotas, guardrails and logging"


@rule("AIINF-041", "MEDIUM", 5, "Golden-path template missing security defaults")
def golden_path(inv: Inventory):
    for r in inv.of("GoldenPathTemplate"):
        defaults = spec(r).get("defaults") or {}
        missing = [k for k in GOLDEN_PATH_DEFAULTS if defaults.get(k) is not True]
        if missing:
            yield ref(r), f"every team that uses this template inherits the gap: {missing}"


@rule("AIINF-042", "MEDIUM", 5, "Serving not wired to central evals and redacted telemetry")
def central_evals(inv: Inventory):
    for r in inv.of("InferenceService", "LLMServer"):
        platform = spec(r).get("platform") or {}
        if not platform.get("eval_suite"):
            yield ref(r), "no registered security/safety eval suite: rollouts cannot be gated"
        if platform.get("telemetry_redaction") is not True:
            yield ref(r), "telemetry is missing or unredacted"


# =========================================================================== engine

def load_resources(*paths: str | Path) -> list[dict]:
    """Read every *.json fixture in the given files or directories (json.loads: data, never code)."""
    files: list[Path] = []
    for p in map(Path, paths):
        files += sorted(p.glob("*.json")) if p.is_dir() else [p]
    resources: list[dict] = []
    for f in files:
        resources += json.loads(f.read_text(encoding="utf-8"))["resources"]
    return resources


def check(resources: list[dict], *, lanes: set[int] | None = None,
          disabled: set[str] | frozenset[str] = frozenset()) -> list[Finding]:
    inv = Inventory(resources)
    findings = []
    for rule_id, r in sorted(RULES.items()):
        if rule_id in disabled or (lanes and r.lane not in lanes):
            continue
        findings += [Finding(rule_id, r.severity, r.lane, obj, msg) for obj, msg in r.fn(inv)]
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check FAKE AI-infrastructure configs.")
    parser.add_argument("paths", nargs="+", help="fixture files or directories of *.json")
    parser.add_argument("--lane", type=int, action="append", choices=sorted(LANES))
    parser.add_argument("--disable", action="append", default=[])
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY))
    args = parser.parse_args(argv)
    findings = check(load_resources(*args.paths), lanes=set(args.lane or []), disabled=set(args.disable))
    for f in findings:
        print(f"{f.severity:8} {f.rule_id}  lane {f.lane}  {f.obj}: {f.message}")
    failed = any(SEVERITY[f.severity] >= SEVERITY[args.fail_on] for f in findings)
    print(f"\n{'FAIL' if failed else 'PASS'}: {len(findings)} finding(s), fail-on={args.fail_on}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
