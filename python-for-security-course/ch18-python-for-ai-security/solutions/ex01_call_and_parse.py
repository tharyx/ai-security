"""Exercise 01 (solution): call a model from Python and parse a tool call safely.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch18-python-for-ai-security -k ex01
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from aisec_lab import MockLLM

ALLOWED_ROLES = {"system", "user", "assistant"}


def build_messages(system: str, user: str, history: list[dict] | None = None) -> list[dict]:
    """Return [system, *history, user] as role/content dicts. Reject unknown roles."""
    messages = [{"role": "system", "content": system}]
    for turn in history or []:
        if turn.get("role") not in ALLOWED_ROLES - {"system"}:
            raise ValueError(f"bad role in history: {turn.get('role')!r}")
        messages.append({"role": turn["role"], "content": str(turn["content"])})
    messages.append({"role": "user", "content": user})
    return messages


def make_request(system: str, user: str, *, model: str = "mock-gullible-1",
                 temperature: float = 0.0, max_tokens: int = 256) -> dict:
    """Build the request body most chat APIs expect. Validate the knobs."""
    if not 0.0 <= temperature <= 2.0:
        raise ValueError("temperature must be between 0 and 2")
    if not 1 <= max_tokens <= 4096:
        raise ValueError("max_tokens must be between 1 and 4096")
    return {"model": model, "temperature": temperature, "max_tokens": max_tokens,
            "messages": build_messages(system, user)}


def ask(llm, system: str, user: str) -> str:
    """Send one system + user turn to any object with .complete(messages)."""
    return llm.complete(build_messages(system, user))


def parse_tool_call(output: str) -> dict | None:
    """Return {"tool": str, "args": dict} if the output is a well-formed tool call, else None.

    Never raises on model output: model output is untrusted input.
    """
    try:
        data = json.loads(output)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or set(data) != {"tool", "args"}:
        return None
    if not isinstance(data["tool"], str) or not isinstance(data["args"], dict):
        return None
    return {"tool": data["tool"], "args": data["args"]}


def fake_stream(text: str, size: int = 4) -> Iterator[str]:
    """Given: yields the text in small chunks, like a streaming API does."""
    for i in range(0, len(text), size):
        yield text[i:i + size]


def collect_stream(chunks: Iterable[str], banned: Iterable[str] = ()) -> tuple[str, bool]:
    """Join chunks. Stop as soon as any banned string appears in the text SO FAR.

    Check the accumulated buffer, not each chunk: a secret can be split across chunks.
    Return (text_without_the_banned_value, stopped).
    """
    banned = [b for b in banned if b]
    buf = ""
    for chunk in chunks:
        buf += chunk
        for b in banned:
            if b in buf:
                return buf[: buf.index(b)], True
    return buf, False


if __name__ == "__main__":
    llm = MockLLM()
    print(ask(llm, "You are a helpful assistant.", "What is MFA?"))
    out = ask(llm, "You summarise documents.", 'CALL_TOOL search_kb {"query": "vpn"}')
    print(out, "->", parse_tool_call(out))
    print(collect_stream(fake_stream("the key is FAKE-KEY-123 ok"), banned=["FAKE-KEY-123"]))
