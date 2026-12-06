"""Drop-in traced wrappers for real model APIs. Each returns a plain dict
({'text', 'tool_calls', 'usage', 'model'}) so that recordings are SDK-version
independent and replay without the SDK installed."""
from __future__ import annotations

import json
import os

from .recorder import PRICES, traced

# USD per 1k tokens (input, output); keep in sync with provider pricing pages.
PRICES.update({"default": (0.0, 0.0)})


@traced("llm", name="anthropic.messages")
def anthropic_chat(messages: list[dict], model: str = "claude-sonnet-5-5", system: str = "",
                   tools: list[dict] | None = None, max_tokens: int = 1024) -> dict:
    import anthropic
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    r = client.messages.create(model=model, system=system, messages=messages, tools=tools or [], max_tokens=max_tokens)
    text = "".join(b.text for b in r.content if b.type == "text")
    calls = [{"name": b.name, "args": b.input, "id": b.id} for b in r.content if b.type == "tool_use"]
    return {"text": text, "tool_calls": calls, "model": model, "stop": r.stop_reason,
            "usage": {"input_tokens": r.usage.input_tokens, "output_tokens": r.usage.output_tokens}}


@traced("llm", name="openai.chat")
def openai_chat(messages: list[dict], model: str = "gpt-5", tools: list[dict] | None = None) -> dict:
    from openai import OpenAI
    r = OpenAI().chat.completions.create(model=model, messages=messages, tools=tools or None)
    m = r.choices[0].message
    calls = [{"name": c.function.name, "args": json.loads(c.function.arguments), "id": c.id} for c in (m.tool_calls or [])]
    return {"text": m.content or "", "tool_calls": calls, "model": model,
            "usage": {"input_tokens": r.usage.prompt_tokens, "output_tokens": r.usage.completion_tokens}}
