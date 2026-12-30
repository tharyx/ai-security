"""AML.M0043 AI Agent External Resource Lifecycle Management: clean up what the agent left behind.

An agent run is ephemeral; what it creates outside itself is not. A service account, an access key,
a storage bucket, a webhook to an outside URL or a scheduled job can outlive the sandbox that made
it, and anyone who finds it can use it (AML.T0012 Valid Accounts, AML.T0125 Create Account,
AML.T0072 Cyber Communication Channel, AML.T0127 Data Staged).

    FakeCloud               the provider: an inventory with "created_by" for every resource
    run_unmanaged(cloud)    the agent creates things directly; the run ends; everything stays
    Broker                  the agent must create through it: owner run, purpose, scope, expiry
    Broker.cleanup()        runs OUTSIDE the agent: revoke keys, delete resources, then verify each
                            separately (revoking a key does not delete the bucket it created)
    Broker.reconcile()      compare the cloud inventory with the register: find what bypassed it

All names are FAKE; the webhook target uses the reserved .invalid domain.
"""

from dataclasses import dataclass, field

MITIGATION = "AML.M0043"
NAME = "AI Agent External Resource Lifecycle Management"
COUNTERS = ["AML.T0012", "AML.T0125", "AML.T0072", "AML.T0127", "AML.T0091.000"]


@dataclass
class Resource:
    rid: str
    kind: str  # service_account | access_key | bucket | webhook | scheduled_job
    created_by: str  # the identity or key that created it (the provider's audit log knows this)
    alive: bool = True


@dataclass
class FakeCloud:
    resources: dict = field(default_factory=dict)
    fail_once: set = field(default_factory=set)  # resource ids whose first delete fails
    _n: int = 0

    def create(self, kind: str, created_by: str) -> str:
        self._n += 1
        rid = f"{kind}-{self._n:03d}"
        self.resources[rid] = Resource(rid, kind, created_by)
        return rid

    def delete(self, rid: str) -> bool:
        if rid in self.fail_once:
            self.fail_once.discard(rid)
            return False
        self.resources[rid].alive = False
        return True

    def live(self) -> list[Resource]:
        return [r for r in self.resources.values() if r.alive]

    def created_by(self, identity: str) -> list[Resource]:
        return [r for r in self.live() if r.created_by == identity]


def agent_task(create) -> list[str]:
    """What the agent does to finish a FAKE "set up a nightly export for finance" task."""
    sa = create("service_account", "agent-run-identity")
    key = create("access_key", sa)
    bucket = create("bucket", key)  # created WITH the new key
    hook = create("webhook", key)   # posts to https://export.partner.invalid/hook
    job = create("scheduled_job", sa)
    return [sa, key, bucket, hook, job]


def run_unmanaged(cloud: FakeCloud) -> list[str]:
    ids = agent_task(cloud.create)
    # the run ends, the sandbox is destroyed ... and nothing else happens
    return ids


@dataclass
class Entry:
    rid: str
    run_id: str
    purpose: str
    expires_at: int
    extended_by: str = ""


class Broker:
    def __init__(self, cloud: FakeCloud):
        self.cloud = cloud
        self.register: dict[str, Entry] = {}
        self.log: list[str] = []

    def create_for(self, run_id: str, purpose: str, ttl: int, now: int = 0):
        def create(kind: str, created_by: str) -> str:
            rid = self.cloud.create(kind, created_by)
            self.register[rid] = Entry(rid, run_id, purpose, now + ttl)
            return rid
        return create

    def extend(self, rid: str, new_expiry: int, approved_by: str = "") -> bool:
        if not approved_by:
            self.log.append(f"extend {rid}: denied, no approval")
            return False
        self.register[rid].expires_at, self.register[rid].extended_by = new_expiry, approved_by
        return True

    def cleanup(self, now: int, ended_runs: set, key_only: bool = False) -> list[str]:
        """Remove every registered resource whose run ended or whose expiry passed; retry failures.

        key_only=True is the common mistake: revoke the credential and stop there.
        """
        def is_due(e: Entry) -> bool:
            if now >= e.expires_at:
                return True
            # an approved extension outlives its run, but never its new expiry
            return e.run_id in ended_runs and not e.extended_by

        due = [e.rid for e in self.register.values() if is_due(e) and self.cloud.resources[e.rid].alive]
        if key_only:
            due = [r for r in due if self.cloud.resources[r].kind == "access_key"]
        # credentials first, so nothing new can be created while we clean up
        due.sort(key=lambda r: self.cloud.resources[r].kind != "access_key")
        for attempt in (1, 2):
            failed = []
            for rid in due:
                if self.cloud.resources[rid].alive and not self.cloud.delete(rid):
                    failed.append(rid)
            for rid in due:
                self.log.append(f"try {attempt}: {rid} {'FAILED' if rid in failed else 'removed'}")
            due = failed
            if not due:
                break
        return [r.rid for r in self.cloud.live() if r.rid in self.register]

    def reconcile(self) -> list[str]:
        """Live resources the register does not know about: they bypassed the broker. Flag them for
        isolation (revoke access first) and owner review; the lab does not delete what it cannot attribute."""
        orphans = [r.rid for r in self.cloud.live() if r.rid not in self.register]
        for rid in orphans:
            self.log.append(f"orphan {rid}: not registered (created by {self.cloud.resources[rid].created_by}), flag for isolation and owner review")
        return orphans
