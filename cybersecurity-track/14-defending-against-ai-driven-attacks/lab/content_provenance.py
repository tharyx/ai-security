"""(i) Content provenance as ONE fraud signal: a toy manifest verifier (lesson 06, section 2.8).

A C2PA-style "content credential" is a signed manifest: statements about the asset (who made it,
with which tool, whether AI generated it, which earlier assets went into it), bound to the asset
by a hash, and signed by the tool or device that made it. This toy keeps that shape:

    manifest = {claim_generator, signer, assertions, asset_sha256, ingredients, signature}

and simplifies the crypto on purpose: the "signature" is an HMAC with a per-signer lab key, and
the "trust list" is a set of signer names. Real C2PA uses COSE signatures with X.509 certificates
and published trust lists; use a real C2PA SDK for real files.

What the verifier returns, and what each result does NOT mean:

    VERIFIED          trusted signer, signature and hash match, ingredients verified.
                      Says who signed what; NOT that the content is true.
    TAMPERED          the asset or the manifest changed after signing.
    UNTRUSTED_SIGNER  well-formed, but the signer is not on our trust list.
    BROKEN_CHAIN      an ingredient's manifest is missing or does not verify.
    NO_MANIFEST       nothing to check: UNKNOWN, not fake. Screenshots, re-encodes and most
                      uploads strip metadata, and most genuine content has no manifest at all.

A watermark detector (SynthID-style) is a separate, probabilistic signal that only knows its own
vendor's watermark: "not detected" never means "made by a person".

Standard library only; FAKE assets (short strings) and FAKE signers under .example.
"""

import copy
import hashlib
import hmac
import json
from dataclasses import dataclass

TRUSTED_SIGNERS = {"camera-maker.example", "newsroom.example", "genai-studio.example"}
AI_SOURCE_TYPES = {"trainedAlgorithmicMedia", "compositeWithTrainedAlgorithmicMedia"}   # IPTC terms C2PA uses


def _lab_key(signer: str) -> bytes:
    """Deterministic per-signer key for the toy (a real signer holds a private key and a certificate)."""
    return hashlib.sha256(("lab-signing-key:" + signer).encode()).digest()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(manifest: dict) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign(asset: bytes, signer: str, generator: str, assertions: dict, ingredients=()) -> dict:
    """Make a manifest for asset. ingredients: manifests of the assets it was made from."""
    m = {
        "claim_generator": generator,
        "signer": signer,
        "assertions": assertions,
        "asset_sha256": sha256(asset),
        "ingredients": [{"manifest_sha256": sha256(_canonical(i) + i["signature"].encode()), "manifest": i}
                        for i in ingredients],
    }
    m["signature"] = hmac.new(_lab_key(signer), _canonical(m), "sha256").hexdigest()
    return m


@dataclass(frozen=True)
class Result:
    status: str
    detail: str
    ai_declared: bool = False


def _check_manifest(m: dict, trusted: set):
    expected = hmac.new(_lab_key(m.get("signer", "")), _canonical(m), "sha256").hexdigest()
    if not hmac.compare_digest(expected, m.get("signature", "")):
        return "TAMPERED", "manifest signature does not match its contents"
    if m["signer"] not in trusted:
        return "UNTRUSTED_SIGNER", f"signed by {m['signer']}, not on the trust list"
    for ing in m.get("ingredients", []):
        im = ing.get("manifest")
        if im is None or sha256(_canonical(im) + im.get("signature", "").encode()) != ing["manifest_sha256"]:
            return "BROKEN_CHAIN", "an ingredient manifest is missing or was changed"
        status, detail = _check_manifest(im, trusted)
        if status != "VERIFIED":
            return "BROKEN_CHAIN", f"ingredient: {detail}"
    return "VERIFIED", f"signed by {m['signer']} with {m['claim_generator']}"


def verify(asset: bytes, manifest, trusted=None) -> Result:
    trusted = TRUSTED_SIGNERS if trusted is None else trusted
    if manifest is None:
        return Result("NO_MANIFEST", "no content credential: provenance unknown (not evidence of a fake)")
    status, detail = _check_manifest(manifest, trusted)
    if status == "VERIFIED" and manifest["asset_sha256"] != sha256(asset):
        status, detail = "TAMPERED", "asset changed after signing (hash mismatch)"
    ai = manifest.get("assertions", {}).get("digital_source_type") in AI_SOURCE_TYPES
    return Result(status, detail, ai_declared=ai and status == "VERIFIED")


def fraud_signal(result: Result, watermark: str = "not_checked") -> tuple:
    """Turn provenance + watermark into (weight, advice) for a KYC or fraud case. Never a verdict alone.

    watermark: "detected", "not_detected" or "not_checked" (a vendor detector's answer for its own mark).
    """
    if result.status == "VERIFIED" and result.ai_declared or watermark == "detected":
        return 3, "AI-generated per signed manifest or watermark: not a live capture; route to review"
    if result.status == "TAMPERED":
        return 2, "credential present but broken: edited after signing; ask for a fresh capture"
    if result.status == "BROKEN_CHAIN":
        return 1, "signer is trusted, but an earlier source does not verify: find the original"
    if result.status == "UNTRUSTED_SIGNER":
        return 1, "signer unknown to us: treat as no provenance, check the other layers"
    if result.status == "VERIFIED":
        return 0, "provenance supports the capture claim; still check liveness, device and replay layers"
    return 0, "no provenance: UNKNOWN; decide on the other layers (most genuine uploads look like this)"


def samples() -> list:
    """FAKE assets for the demo and tests: (name, asset_bytes, manifest, watermark)."""
    photo = b"FAKE-JPEG: customer selfie, branch camera"
    cam = sign(photo, "camera-maker.example", "ExampleCam firmware 4.2",
               {"action": "captured", "digital_source_type": "digitalCapture"})
    edited = b"FAKE-JPEG: customer selfie, cropped by newsroom"
    news = sign(edited, "newsroom.example", "Example Editor 9",
                {"action": "cropped", "digital_source_type": "digitalCapture"}, ingredients=[cam])
    gen = b"FAKE-PNG: synthetic face"
    ai = sign(gen, "genai-studio.example", "Example Image Model 3",
              {"action": "created", "digital_source_type": "trainedAlgorithmicMedia"})
    swapped = b"FAKE-JPEG: customer selfie with a different face pasted in"
    forged = copy.deepcopy(cam)
    forged["assertions"]["action"] = "captured live at branch 12"           # edit the manifest text
    resigned = sign(gen, "studio-unknown.example", "Unknown tool",
                    {"action": "captured", "digital_source_type": "digitalCapture"})
    crop = b"FAKE-PNG: crop of the re-signed synthetic face"
    laundered = sign(crop, "newsroom.example", "Example Editor 9",
                     {"action": "cropped", "digital_source_type": "digitalCapture"}, ingredients=[resigned])
    return [
        ("camera capture, signed", photo, cam, "not_detected"),
        ("cropped by a newsroom (ingredient chain)", edited, news, "not_detected"),
        ("AI image, signed as AI", gen, ai, "not_checked"),
        ("face swapped after signing", swapped, cam, "not_detected"),
        ("manifest text edited", photo, forged, "not_detected"),
        ("AI image re-signed as 'captured' by unknown signer", gen, resigned, "detected"),
        ("trusted crop of an untrusted source", crop, laundered, "not_checked"),
        ("screenshot (metadata stripped)", b"FAKE-PNG: screenshot of the AI image", None, "not_checked"),
    ]


def main() -> None:
    print("=== (i) CONTENT PROVENANCE AS ONE SIGNAL (toy C2PA-style manifests, FAKE assets) ===")
    print(f"{'asset':52} {'status':17} {'w':>2}  advice")
    for name, asset, manifest, wm in samples():
        r = verify(asset, manifest)
        w, advice = fraud_signal(r, wm)
        print(f"{name:52} {r.status:17} {w:>2}  {advice}")
        print(f"{'':52} {'':17}     ({r.detail}; watermark: {wm})")


if __name__ == "__main__":
    main()
