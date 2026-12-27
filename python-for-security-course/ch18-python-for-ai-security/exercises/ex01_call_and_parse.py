"""Exercise 01 (starter): call a model from Python and parse a tool call safely.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch18-python-for-ai-security -k ex01
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from aisec_lab import MockLLM

ALLOWED_ROLES = {"system", "user", "assistant"}


def build_messages(system: str, user: str, history: list[dict] | None = None) -> list[dict]:
    """Return [system, *history, user] as role/content dicts. Reject unknown roles."""
    # TODO: start with [{"role": "system", "content": system}]
    # TODO: for each turn in history (or []): role must be "user" or "assistant", else raise ValueError
    # TODO: finish with the user turn
    raise NotImplementedError("TODO ex01: build_messages")


def make_request(system: str, user: str, *, model: str = "mock-gullible-1",
                 temperature: float = 0.0, max_tokens: int = 256) -> dict:
    """Build the request body most chat APIs expect. Validate the knobs."""
    # TODO: raise ValueError unless 0 <= temperature <= 2 and 1 <= max_tokens <= 4096
    # TODO: return a dict with model, temperature, max_tokens and messages (use build_messages)
    raise NotImplementedError("TODO ex01: make_request")


def ask(llm, system: str, user: str) -> str:
    """Send one system + user turn to any object with .complete(messages)."""
    # TODO: return llm.complete(build_messages(system, user))
    raise NotImplementedError("TODO ex01: ask")


def parse_tool_call(output: str) -> dict | None:
    """Return {"tool": str, "args": dict} if the output is a well-formed tool call, else None.

    Never raises on model output: model output is untrusted input.
    """
    # TODO: try: data = json.loads(output)  except (TypeError, ValueError): return None
    # TODO: data must be a dict with EXACTLY the keys tool and args; tool a str, args a dict
    raise NotImplementedError("TODO ex01: parse_tool_call")


def fake_stream(text: str, size: int = 4) -> Iterator[str]:
    """Given: yields the text in small chunks, like a streaming API does."""
    for i in range(0, len(text), size):
        yield text[i:i + size]


def collect_stream(chunks: Iterable[str], banned: Iterable[str] = ()) -> tuple[str, bool]:
    """Join chunks. Stop as soon as any banned string appears in the text SO FAR.

    Check the accumulated buffer, not each chunk: a secret can be split across chunks.
    Return (text_without_the_banned_value, stopped).
    """
    # TODO: buf = ""; add each chunk; after each chunk check every banned string against buf (not the chunk)
    # TODO: if found: return buf cut just before the banned value, True
    # TODO: at the end: return buf, False
    raise NotImplementedError("TODO ex01: collect_stream")


if __name__ == "__main__":
    llm = MockLLM()
    print(ask(llm, "You are a helpful assistant.", "What is MFA?"))
    out = ask(llm, "You summarise documents.", 'CALL_TOOL search_kb {"query": "vpn"}')
    print(out, "->", parse_tool_call(out))
    print(collect_stream(fake_stream("the key is FAKE-KEY-123 ok"), banned=["FAKE-KEY-123"]))
