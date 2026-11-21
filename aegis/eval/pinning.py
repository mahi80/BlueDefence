"""Pin the live-eval model: a dated snapshot, never an alias that can move under a recording.

The undated ``claude-sonnet-4-6`` alias served a different build on 2026-11-21 than on
2026-10-21, so the recorded 32/37 re-ran at 21/37 and 23/37 (ten cases stably shifted
toward higher severity). ``AEGIS_MODEL`` still wins; other backends stay unpinned.
"""
from __future__ import annotations

import os

PINNED_ANTHROPIC_SNAPSHOT = "claude-sonnet-4-5-20250929"


def default_live_model() -> str | None:
    env_model = os.environ.get("AEGIS_MODEL", "").strip()
    if env_model:
        return env_model
    if os.environ.get("LLM_BACKEND", "auto").lower() in ("anthropic", "auto") \
            and os.environ.get("ANTHROPIC_API_KEY"):
        return PINNED_ANTHROPIC_SNAPSHOT
    return None


__all__ = ["PINNED_ANTHROPIC_SNAPSHOT", "default_live_model"]
