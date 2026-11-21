"""The live eval must be deterministic and pinned.

2026-11-21: the undated ``claude-sonnet-4-6`` alias moved between recordings and the Anthropic
client never set ``temperature``, so the same 46 cases scored 32/37, then 21/37 and 23/37.
These tests hold the fix in place.
"""
from __future__ import annotations


class _Block:
    type = "text"
    text = "ok"


class _Usage:
    input_tokens = 1
    output_tokens = 1
    cache_creation_input_tokens = 0
    cache_read_input_tokens = 0


class _Message:
    content = [_Block()]
    usage = _Usage()


def _fake_anthropic(seen: dict):
    class FakeAnthropic:
        def __init__(self, **kw):
            class Messages:
                def create(self, **kwargs):
                    seen.update(kwargs)
                    return _Message()

            self.messages = Messages()

    return FakeAnthropic


def test_anthropic_calls_carry_temperature_zero(monkeypatch):
    import anthropic
    seen: dict = {}
    monkeypatch.setattr(anthropic, "Anthropic", _fake_anthropic(seen))
    monkeypatch.delenv("AEGIS_LLM_TEMPERATURE", raising=False)
    from aegis.agents.shared.llm_client import AnthropicClient
    c = AnthropicClient(model="claude-sonnet-4-5-20250929")
    c.complete("sys", "user", max_tokens=8)
    assert seen["temperature"] == 0.0


def test_temperature_env_can_raise_it(monkeypatch):
    import anthropic
    seen: dict = {}
    monkeypatch.setattr(anthropic, "Anthropic", _fake_anthropic(seen))
    monkeypatch.setenv("AEGIS_LLM_TEMPERATURE", "0.4")
    from aegis.agents.shared.llm_client import AnthropicClient
    c = AnthropicClient(model="claude-sonnet-4-5-20250929")
    c.complete("sys", "user", max_tokens=8)
    assert seen["temperature"] == 0.4


def test_swarm_timing_pins_a_dated_snapshot(monkeypatch):
    monkeypatch.delenv("AEGIS_MODEL", raising=False)
    monkeypatch.setenv("LLM_BACKEND", "auto")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    from aegis.eval import swarm_timing
    assert swarm_timing._default_live_model() == swarm_timing.PINNED_ANTHROPIC_SNAPSHOT


def test_swarm_timing_keeps_the_operator_override(monkeypatch):
    monkeypatch.setenv("AEGIS_MODEL", "claude-sonnet-4-6")
    from aegis.eval import swarm_timing
    assert swarm_timing._default_live_model() == "claude-sonnet-4-6"


def test_swarm_timing_does_not_pin_an_anthropic_id_for_other_backends(monkeypatch):
    monkeypatch.delenv("AEGIS_MODEL", raising=False)
    monkeypatch.setenv("LLM_BACKEND", "vllm")
    from aegis.eval import swarm_timing
    assert swarm_timing._default_live_model() is None
