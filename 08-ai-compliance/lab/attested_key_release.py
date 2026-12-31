"""Attestation-gated key release: a key broker that gives a decryption key only to a TEE
whose signed attestation report proves it runs the approved code, in a safe configuration.

Idea in one line: the model weights (or the customer data) are encrypted; the key lives in a
key broker; a confidential VM or enclave asks for the key and sends a fresh, hardware-signed
report of what it is; the broker checks the report against a release policy and only then
sends the key, wrapped so that only that TEE can unwrap it.

    TEE (enclave / confidential VM, optional confidential GPU)
      1. ask broker for a nonce                      <- broker: issue_nonce()
      2. hardware signs a report: measurement (hash of the loaded code), debug flag,
         TCB (firmware / microcode) version, nonce, hash of the TEE's public key,
         and (optionally) the GPU's confidential-computing mode
      3. send report + public key                    -> broker: request_key()
                                                        verify_report(): signature, nonce,
                                                        measurement, debug, TCB, key binding,
                                                        GPU mode
      4. receive the key wrapped to its public key   <- only on PASS; every decision logged

Real services that work this way (names only, verify the current docs): Azure Key Vault /
Managed HSM Secure Key Release with Microsoft Azure Attestation; AWS KMS key policies with
kms:RecipientAttestation condition keys for Nitro Enclaves; GPU attestation through NVIDIA's
attestation SDK and services before a confidential GPU accepts work.

TOY ONLY. The "hardware signature" is an HMAC with a made-up vendor key, the key wrap is a
Diffie-Hellman exchange over a toy prime with no authentication of its own, and nothing here
resists side channels. Fake data, offline, deterministic. Never use this code to protect
anything real: use the cloud provider's attestation service and key broker.
"""

import hashlib
import hmac
import json
import random
from dataclasses import dataclass, field

# ---- toy crypto ------------------------------------------------------------------------------

# Toy Diffie-Hellman group: the Mersenne prime 2^521 - 1 with generator 3. Fine for a
# classroom demo of "only the holder of the private value can unwrap"; not a vetted group.
P = 2**521 - 1
G = 3


def _vendor_root_key(vendor: str) -> bytes:
    """Stand-in for the CPU/GPU vendor's signing key (built at runtime, fake)."""
    return hashlib.sha256(("toy-hardware-root::" + vendor).encode()).digest()


TRUSTED_VENDOR = "toy-silicon-vendor"


def _canonical(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def measure(code: bytes) -> str:
    """Measurement = hash of what was loaded into the TEE (like a launch digest or PCR0)."""
    return hashlib.sha384(code).hexdigest()


def _pad(shared: int, length: int) -> bytes:
    out = b""
    counter = 0
    seed = shared.to_bytes((shared.bit_length() + 7) // 8 or 1, "big")
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def public_key_hash(public_key: int) -> str:
    return hashlib.sha256(str(public_key).encode()).hexdigest()


# ---- the TEE side --------------------------------------------------------------------------


@dataclass
class AttestationReport:
    tee_type: str              # e.g. "toy-snp-vm"
    measurement: str           # hash of the loaded code
    debug: bool                # debug mode lets the host read TEE memory: never release keys to it
    tcb_version: int           # firmware / microcode security version
    nonce: str                 # freshness: must be the broker's nonce for THIS request
    report_data: str           # hash of the TEE's public key: binds the key to this TEE
    gpu_cc_mode: str = "none"  # "on", "off", "devtools" or "none" (no GPU attached)
    vendor: str = TRUSTED_VENDOR
    signature: str = ""

    def signed_fields(self) -> dict:
        return {
            "tee_type": self.tee_type,
            "measurement": self.measurement,
            "debug": self.debug,
            "tcb_version": self.tcb_version,
            "nonce": self.nonce,
            "report_data": self.report_data,
            "gpu_cc_mode": self.gpu_cc_mode,
            "vendor": self.vendor,
        }


class ToyTEE:
    """A fake confidential VM. The 'hardware' signs reports about whatever code it loaded."""

    def __init__(self, code: bytes, *, debug: bool = False, tcb_version: int = 7,
                 gpu_cc_mode: str = "on", vendor: str = TRUSTED_VENDOR, seed: int = 1):
        self.code = code
        self.debug = debug
        self.tcb_version = tcb_version
        self.gpu_cc_mode = gpu_cc_mode
        self.vendor = vendor
        rng = random.Random(seed)
        self._private = rng.randrange(2, P - 2)
        self.public_key = pow(G, self._private, P)

    def attest(self, nonce: str) -> AttestationReport:
        report = AttestationReport(
            tee_type="toy-snp-vm",
            measurement=measure(self.code),
            debug=self.debug,
            tcb_version=self.tcb_version,
            nonce=nonce,
            report_data=public_key_hash(self.public_key),
            gpu_cc_mode=self.gpu_cc_mode,
            vendor=self.vendor,
        )
        report.signature = sign(report)
        return report

    def unwrap(self, wrapped: "WrappedKey") -> bytes:
        shared = pow(wrapped.broker_public, self._private, P)
        return _xor(wrapped.ciphertext, _pad(shared, len(wrapped.ciphertext)))


def sign(report: AttestationReport) -> str:
    """The 'hardware' signs the report with the vendor key the TEE claims to be from."""
    return hmac.new(_vendor_root_key(report.vendor), _canonical(report.signed_fields()),
                    hashlib.sha256).hexdigest()


# ---- the verifier and the key broker -------------------------------------------------------


@dataclass
class ReleasePolicy:
    allowed_measurements: set
    min_tcb_version: int = 7
    allow_debug: bool = False
    require_gpu_cc_mode: str = "on"        # "on", or "" when no GPU is involved
    trusted_vendors: tuple = (TRUSTED_VENDOR,)


@dataclass
class WrappedKey:
    key_id: str
    broker_public: int
    ciphertext: bytes


@dataclass
class Decision:
    key_id: str
    released: bool
    reasons: list
    measurement: str


def verify_report(report: AttestationReport, policy: ReleasePolicy, expected_nonce: str,
                  presented_public_key: int) -> list:
    """Return every failed check (empty list = PASS). Checks all of them, not just the first."""
    reasons = []
    vendor_ok = report.vendor in policy.trusted_vendors
    if not vendor_ok:
        reasons.append("UNTRUSTED_VENDOR")
    expected_sig = hmac.new(_vendor_root_key(policy.trusted_vendors[0] if not vendor_ok
                                             else report.vendor),
                            _canonical(report.signed_fields()), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, report.signature or ""):
        reasons.append("BAD_SIGNATURE")
    if report.nonce != expected_nonce:
        reasons.append("NONCE_MISMATCH")
    if report.measurement not in policy.allowed_measurements:
        reasons.append("MEASUREMENT_NOT_ALLOWED")
    if report.debug and not policy.allow_debug:
        reasons.append("DEBUG_ENABLED")
    if report.tcb_version < policy.min_tcb_version:
        reasons.append("TCB_TOO_OLD")
    if report.report_data != public_key_hash(presented_public_key):
        reasons.append("KEY_BINDING_MISMATCH")
    if policy.require_gpu_cc_mode and report.gpu_cc_mode != policy.require_gpu_cc_mode:
        reasons.append("GPU_CC_MODE_" + report.gpu_cc_mode.upper())
    return reasons


@dataclass
class KeyBroker:
    """Holds data keys and releases them only to attested TEEs. Logs every decision."""

    policies: dict                                  # key_id -> ReleasePolicy
    keys: dict                                      # key_id -> bytes (fake data keys)
    seed: int = 99
    audit_log: list = field(default_factory=list)
    _outstanding: dict = field(default_factory=dict)  # nonce -> key_id
    _counter: int = 0

    def issue_nonce(self, key_id: str) -> str:
        self._counter += 1
        nonce = hashlib.sha256(f"{self.seed}:{key_id}:{self._counter}".encode()).hexdigest()[:32]
        self._outstanding[nonce] = key_id
        return nonce

    def request_key(self, key_id: str, report: AttestationReport, public_key: int,
                    nonce: str):
        """Return (WrappedKey or None, Decision). A nonce is single-use, pass or fail."""
        reasons = []
        if key_id not in self.keys or key_id not in self.policies:
            reasons.append("UNKNOWN_KEY")
        issued_for = self._outstanding.pop(nonce, None)
        if issued_for is None:
            reasons.append("NONCE_UNKNOWN_OR_USED")
        elif issued_for != key_id:
            reasons.append("NONCE_FOR_OTHER_KEY")
        if "UNKNOWN_KEY" not in reasons:
            reasons += verify_report(report, self.policies[key_id], nonce, public_key)
        decision = Decision(key_id, not reasons, reasons, report.measurement[:16])
        self.audit_log.append(decision)
        if reasons:
            return None, decision
        return self._wrap(key_id, public_key), decision

    def _wrap(self, key_id: str, public_key: int) -> WrappedKey:
        rng = random.Random(f"{self.seed}:{key_id}:{self._counter}:wrap")
        eph = rng.randrange(2, P - 2)
        shared = pow(public_key, eph, P)
        key = self.keys[key_id]
        return WrappedKey(key_id, pow(G, eph, P), _xor(key, _pad(shared, len(key))))


def naive_release(broker: KeyBroker, key_id: str, report: AttestationReport, public_key: int):
    """VULNERABLE: 'we use confidential computing' - but the only check is that the report is
    signed by the vendor. No nonce, no measurement allowlist, no debug or TCB check, no key
    binding, no GPU mode. A debug VM, old firmware, a replayed report or the wrong code all
    get the key."""
    expected = hmac.new(_vendor_root_key(report.vendor), _canonical(report.signed_fields()),
                        hashlib.sha256).hexdigest()
    if hmac.compare_digest(expected, report.signature):
        return broker._wrap(key_id, public_key)
    return None


# ---- demo -----------------------------------------------------------------------------------

APPROVED_IMAGE = b"inference-server v2.3.1 + model loader (fake image bytes)"
PATCHED_IMAGE = b"inference-server v2.3.2 + model loader (fake image bytes)"
TAMPERED_IMAGE = b"inference-server v2.3.1 + model loader + exfil hook (fake)"


def make_broker() -> KeyBroker:
    weights_key = hashlib.sha256(b"fake weights data key for model-x.example").digest()
    policy = ReleasePolicy(allowed_measurements={measure(APPROVED_IMAGE)})
    return KeyBroker(policies={"model-x-weights": policy}, keys={"model-x-weights": weights_key})


def scenarios():
    """Return [(name, gated Decision, naive_released)] for the demo table."""
    rows = []

    def run(name, tee, *, replay=None, swap_pubkey=None, tamper=None):
        broker = make_broker()
        nonce = broker.issue_nonce("model-x-weights")
        report = replay if replay is not None else tee.attest(nonce)
        if tamper:
            tamper(report)
        pub = swap_pubkey if swap_pubkey is not None else tee.public_key
        _wrapped, decision = broker.request_key("model-x-weights", report, pub, nonce)
        naive = naive_release(make_broker(), "model-x-weights", report, pub)
        rows.append((name, decision, naive is not None))

    good = ToyTEE(APPROVED_IMAGE)
    run("approved image, CC on", good)
    run("debug mode on", ToyTEE(APPROVED_IMAGE, debug=True))
    run("tampered image", ToyTEE(TAMPERED_IMAGE))
    run("old firmware (TCB 5)", ToyTEE(APPROVED_IMAGE, tcb_version=5))
    run("GPU in devtools mode", ToyTEE(APPROVED_IMAGE, gpu_cc_mode="devtools"))
    run("replayed old report", good, replay=good.attest("old-nonce-from-yesterday"))
    attacker = ToyTEE(APPROVED_IMAGE, seed=666)
    run("relayed report, attacker key", good, swap_pubkey=attacker.public_key)
    run("software emulator, own vendor key", ToyTEE(APPROVED_IMAGE, vendor="emulator"))

    def flip_debug(r):
        r.debug = False
    run("report edited after signing", ToyTEE(APPROVED_IMAGE, debug=True), tamper=flip_debug)
    return rows


def main() -> None:
    print("=== Attestation-gated key release (toy) ===")
    print(f"{'scenario':36} {'gated broker':14} {'naive broker':13} reasons")
    for name, decision, naive_released in scenarios():
        gated = "RELEASED" if decision.released else "DENIED"
        naive = "RELEASED" if naive_released else "DENIED"
        print(f"{name:36} {gated:14} {naive:13} {', '.join(decision.reasons) or '-'}")

    broker = make_broker()
    tee = ToyTEE(APPROVED_IMAGE)
    nonce = broker.issue_nonce("model-x-weights")
    wrapped, _ = broker.request_key("model-x-weights", tee.attest(nonce), tee.public_key, nonce)
    print()
    print("On the wire the key is wrapped:", wrapped.ciphertext.hex()[:24], "...")
    print("The attested TEE unwraps it:   ", tee.unwrap(wrapped) == broker.keys["model-x-weights"])
    print("A host without the TEE's private value cannot:",
          ToyTEE(APPROVED_IMAGE, seed=666).unwrap(wrapped) != broker.keys["model-x-weights"])
    print("Audit log entries:", len(broker.audit_log), "| key material in log:",
          any(broker.keys["model-x-weights"].hex() in repr(d) for d in broker.audit_log))


if __name__ == "__main__":
    main()
