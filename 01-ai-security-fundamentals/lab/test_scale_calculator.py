"""Tests for the inference and training at scale calculator (lesson 01c).

Run from the repository root:
    python -m pytest 01-ai-security-fundamentals/lab/test_scale_calculator.py -v
"""

import pytest

from aisec_lab import load_lab_module

sc = load_lab_module(__file__, "scale_calculator")
GB = sc.GB


def test_weight_memory_is_params_times_bytes():
    assert sc.weight_bytes(70e9, "bf16") == 140 * GB
    assert sc.weight_bytes(70e9, "int8") == 70 * GB
    assert sc.weight_bytes(70e9, "int4") == 35 * GB


def test_quantization_shrinks_memory_but_never_below_the_bits():
    assert sc.weight_bytes(8e9, "int4") == sc.weight_bytes(8e9, "bf16") / 4


def test_kv_cache_formula_for_an_8b_class_model():
    # 2 x 32 layers x 8 kv heads x 128 dims x 8192 tokens x 2 bytes = exactly 1 GiB
    assert sc.kv_cache_bytes(sc.SMALL, 8192) == 2 * 32 * 8 * 128 * 8192 * 2 == 1024 ** 3


def test_kv_cache_grows_linearly_with_users_and_tokens():
    one = sc.kv_cache_bytes(sc.SMALL, 4096)
    assert sc.kv_cache_bytes(sc.SMALL, 8192) == 2 * one
    assert sc.kv_cache_bytes(sc.SMALL, 4096, batch=32) == 32 * one


def test_kv_cache_of_many_users_rivals_the_weights():
    # the "other people's prompts" in GPU memory are a big, sensitive asset
    assert sc.kv_cache_bytes(sc.SMALL, 8192, batch=32) > 2 * sc.weight_bytes(sc.SMALL.params)


def test_gpus_needed_rounds_up_and_keeps_headroom():
    assert sc.gpus_needed(72 * GB) == 1
    assert sc.gpus_needed(73 * GB) == 2
    assert sc.gpus_needed(140 * GB) == 2
    assert sc.gpus_needed(1) == 1


def test_moe_keeps_all_experts_in_memory_but_activates_few():
    total, active = sc.moe_active_params(shared=10e9, expert=5e9, experts=16, top_k=2)
    assert (total, active) == (90e9, 20e9)


def test_speculative_decoding_speedup_depends_on_acceptance():
    assert sc.speculative_tokens_per_step(0.0, 4) == 1.0            # draft always rejected
    assert sc.speculative_tokens_per_step(1.0, 4) == 5.0            # all 4 accepted + 1 bonus
    assert sc.speculative_tokens_per_step(0.8, 4) == pytest.approx(3.3616)
    assert sc.speculative_tokens_per_step(0.6, 4) < sc.speculative_tokens_per_step(0.8, 4)


def test_training_state_is_sixteen_bytes_per_parameter():
    assert sc.training_state_bytes(8e9) == 128 * GB


@pytest.mark.parametrize("stage, expected_gb", [(0, 128), (1, 44), (2, 30), (3, 16)])
def test_zero_stages_shard_more_state(stage, expected_gb):
    assert sc.zero_bytes_per_gpu(8e9, 8, stage) == pytest.approx(expected_gb * GB)


def test_zero_stage_three_equals_full_state_divided_by_gpus():
    assert sc.zero_bytes_per_gpu(8e9, 64, 3) == pytest.approx(sc.training_state_bytes(8e9) / 64)


def test_invalid_zero_stage_rejected():
    with pytest.raises(ValueError):
        sc.zero_bytes_per_gpu(8e9, 8, 4)


def test_training_checkpoint_is_much_larger_than_weights():
    assert sc.checkpoint_bytes(70e9, True) == 7 * sc.checkpoint_bytes(70e9, False)


def test_stealing_weights_takes_minutes_not_days():
    minutes = sc.transfer_minutes(sc.checkpoint_bytes(70e9, False), link_gbps=1)
    assert 18 < minutes < 19.5
    assert sc.transfer_minutes(140 * GB, 10) == pytest.approx(minutes / 10)


def test_cost_maths():
    assert sc.gpu_cost(64, 72, 2.5) == 11520
    assert sc.gpu_cost(8, 60, 2.5) == 1200


def test_report_prints_every_section():
    text = "\n".join(sc.report())
    for heading in ("INFERENCE MEMORY", "TRAINING MEMORY", "CHECKPOINTS AS ASSETS", "COST"):
        assert heading in text
    assert "3 x 80 GB GPUs" in text
