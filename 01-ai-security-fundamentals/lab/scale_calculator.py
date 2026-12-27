"""Back-of-the-envelope maths for inference and training at scale, with a security reading
of each number. Standard library only. Used by lesson 01c.

All sizes use decimal units (1 GB = 1e9 bytes), like lesson 01b. The model shapes below are
illustrative ("Llama-3-style": grouped-query attention with 8 KV heads of size 128); check
the real model card for any model you run. Prices are FAKE example numbers.

Run it to print the worked examples:
    python 01-ai-security-fundamentals/lab/scale_calculator.py
"""

from __future__ import annotations

import math
from dataclasses import dataclass

GB = 1e9
BYTES_PER_PARAM = {"fp32": 4, "bf16": 2, "fp16": 2, "fp8": 1, "int8": 1, "int4": 0.5}

# Mixed-precision training with Adam (the ZeRO paper's accounting): 2 bytes fp16/bf16 weights
# + 2 bytes gradients + 12 bytes optimizer state (fp32 master weights, momentum, variance).
TRAIN_BYTES_PER_PARAM = 16


@dataclass(frozen=True)
class ModelShape:
    name: str
    params: float          # total parameters
    layers: int
    kv_heads: int          # key/value heads (fewer than query heads with grouped-query attention)
    head_dim: int


SMALL = ModelShape("8B-class", 8e9, layers=32, kv_heads=8, head_dim=128)
LARGE = ModelShape("70B-class", 70e9, layers=80, kv_heads=8, head_dim=128)


# ---------- inference ------------------------------------------------------------------

def weight_bytes(params: float, dtype: str = "bf16") -> float:
    """Memory for the weights alone: parameters x bytes per parameter."""
    return params * BYTES_PER_PARAM[dtype]


def kv_cache_bytes(shape: ModelShape, seq_len: int, batch: int = 1, dtype: str = "bf16") -> float:
    """KV cache = 2 (K and V) x layers x kv_heads x head_dim x tokens x sequences x bytes."""
    return 2 * shape.layers * shape.kv_heads * shape.head_dim * seq_len * batch * BYTES_PER_PARAM[dtype]


def gpus_needed(total_bytes: float, gpu_gb: float = 80, usable: float = 0.9) -> int:
    """How many GPUs of ``gpu_gb`` are needed if only ``usable`` of each is free for the model."""
    return max(1, math.ceil(total_bytes / (gpu_gb * GB * usable)))


def moe_active_params(shared: float, expert: float, experts: int, top_k: int) -> tuple[float, float]:
    """(total, active per token) for a mixture-of-experts model: every token uses the shared
    part plus ``top_k`` of ``experts`` experts. All experts must still sit in memory."""
    return shared + experts * expert, shared + top_k * expert


def speculative_tokens_per_step(acceptance: float, draft_len: int) -> float:
    """Expected tokens produced per target-model pass when a draft model proposes ``draft_len``
    tokens and each is accepted with probability ``acceptance`` (Leviathan et al., 2023):
    (1 - a^(g+1)) / (1 - a)."""
    if acceptance >= 1:
        return draft_len + 1.0
    return (1 - acceptance ** (draft_len + 1)) / (1 - acceptance)


# ---------- training -------------------------------------------------------------------

def training_state_bytes(params: float) -> float:
    """Weights + gradients + Adam state in mixed precision, without activations."""
    return params * TRAIN_BYTES_PER_PARAM


def zero_bytes_per_gpu(params: float, gpus: int, stage: int) -> float:
    """Per-GPU model state under ZeRO / FSDP-style sharding across ``gpus`` data-parallel ranks.
    stage 0: nothing sharded; 1: optimizer state; 2: + gradients; 3: + weights (like FSDP full shard)."""
    w, g, o = 2 * params, 2 * params, 12 * params
    if stage == 0:
        return w + g + o
    if stage == 1:
        return w + g + o / gpus
    if stage == 2:
        return w + (g + o) / gpus
    if stage == 3:
        return (w + g + o) / gpus
    raise ValueError("stage must be 0, 1, 2 or 3")


def checkpoint_bytes(params: float, with_optimizer: bool) -> float:
    """A weights-only bf16 checkpoint vs a full training checkpoint (weights + Adam state)."""
    return params * (2 + (12 if with_optimizer else 0))


def transfer_minutes(size_bytes: float, link_gbps: float) -> float:
    """Minutes to copy ``size_bytes`` over a ``link_gbps`` link at full speed: your detection window."""
    return size_bytes * 8 / (link_gbps * 1e9) / 60


def gpu_cost(gpus: int, hours: float, price_per_gpu_hour: float) -> float:
    return gpus * hours * price_per_gpu_hour


# ---------- worked examples ------------------------------------------------------------

def _gb(n: float) -> str:
    return f"{n / GB:,.1f} GB"


def report() -> list[str]:
    s, l = SMALL, LARGE
    lines = ["INFERENCE MEMORY"]
    for shape in (s, l):
        for dtype in ("bf16", "int8", "int4"):
            lines.append(f"  {shape.name:9} weights at {dtype:4}: {_gb(weight_bytes(shape.params, dtype)):>9}")
    one = kv_cache_bytes(s, 8192)
    lines.append(f"  {s.name} KV cache, one 8,192-token sequence: {_gb(one)}")
    busy = kv_cache_bytes(s, 8192, batch=32)
    lines.append(f"  {s.name} KV cache, 32 users x 8,192 tokens: {_gb(busy)}  (other users' prompts in GPU memory)")
    total = weight_bytes(l.params) + kv_cache_bytes(l, 8192, batch=16)
    lines.append(f"  {l.name} bf16 + KV for 16 x 8,192 tokens: {_gb(total)} -> {gpus_needed(total)} x 80 GB GPUs")
    tot, act = moe_active_params(shared=10e9, expert=5e9, experts=16, top_k=2)
    lines.append(f"  MoE 16 experts, top-2: {tot / 1e9:.0f}B in memory, {act / 1e9:.0f}B active per token")
    for a in (0.6, 0.8):
        lines.append(f"  speculative decoding, 4 draft tokens, acceptance {a}: "
                     f"{speculative_tokens_per_step(a, 4):.2f} tokens per target pass")
    lines.append("TRAINING MEMORY (weights + gradients + Adam, no activations)")
    lines.append(f"  {s.name} full fine-tune: {_gb(training_state_bytes(s.params))}")
    for stage in (0, 1, 2, 3):
        lines.append(f"  {s.name} on 8 GPUs, ZeRO stage {stage}: {_gb(zero_bytes_per_gpu(s.params, 8, stage))} per GPU")
    lines.append("CHECKPOINTS AS ASSETS")
    for shape in (s, l):
        w, full = checkpoint_bytes(shape.params, False), checkpoint_bytes(shape.params, True)
        lines.append(f"  {shape.name:9} weights-only {_gb(w):>9}, with optimizer {_gb(full):>10}; "
                     f"weights leave over 1 Gbps in {transfer_minutes(w, 1):.1f} min, 10 Gbps in "
                     f"{transfer_minutes(w, 10):.1f} min")
    lines.append("COST (FAKE price 2.50 per GPU-hour)")
    lines.append(f"  64 GPUs x 72 h training run: {gpu_cost(64, 72, 2.50):,.0f}; "
                 f"a hijacked 8-GPU node for a weekend (60 h): {gpu_cost(8, 60, 2.50):,.0f}")
    return lines


if __name__ == "__main__":
    print("\n".join(report()))
