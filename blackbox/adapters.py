"""Traced wrappers for real model APIs. Each returns a plain dict
({'text', 'tool_calls', 'content', 'usage', 'model'}), so recordings don't depend on SDK
versions and replay without the SDK installed."""
from __future__ import annotations

import json
import os

from .recorder import PRICES, traced

# USD per 1M tokens (input, output). Update from the providers' pricing pages before quoting costs.
PRICES.update({})


@traced("llm", name="anthropic.messages")
def anthropic_chat(messages: list[dict], model: str = "claude-sonnet-5-5", system: str = "",
                   tools: list[dict] | None = None, max_tokens: int = 1024) -> dict:
    import anthropic
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    r = client.messages.create(model=model, system=system, messages=messages, tools=tools or [], max_tokens=max_tokens)
    content = [b.model_dump(exclude_none=True) for b in r.content]
    text = "".join(b.text for b in r.content if b.type == "text")
    calls = [{"name": b.name, "args": b.input, "id": b.id} for b in r.content if b.type == "tool_use"]
    return {"text": text, "tool_calls": calls, "content": content, "model": model, "stop": r.stop_reason,
            "usage": {"input_tokens": r.usage.input_tokens, "output_tokens": r.usage.output_tokens}}


@traced("llm", name="gemini.generate_content")
def gemini_chat(contents: list, model: str = "gemini-3.8-flash", system: str = "",
                tools: list[dict] | None = None, max_tokens: int = 8192) -> dict:
    """One Gemini turn with manual function calling (the SDK's automatic calling is off, so
    BlackBox sees and records every tool call). `tools` use the Anthropic-style schema
    ({'name', 'description', 'input_schema'}). `content` is the model's Content object: append
    it to `contents` as-is so Gemini 3 thought signatures survive the next turn.
    `max_tokens` covers thinking *and* output on Gemini 3+, so keep it well above the visible
    reply; `truncated` is True when a turn hit it (its tool call, if any, may be missing)."""
    from google import genai
    from google.genai import types
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    decls = [types.FunctionDeclaration(name=t["name"], description=t.get("description", ""),
                                       parameters_json_schema=t.get("input_schema") or {"type": "object", "properties": {}})
             for t in tools or []]
    cfg = types.GenerateContentConfig(
        system_instruction=system or None, max_output_tokens=max_tokens,
        tools=[types.Tool(function_declarations=decls)] if decls else None,
        automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True))
    r = client.models.generate_content(model=model, contents=contents, config=cfg)
    cand = r.candidates[0] if r.candidates else None
    parts = (cand.content.parts if cand and cand.content and cand.content.parts else []) or []
    text = "".join(p.text for p in parts if getattr(p, "text", None) and not getattr(p, "thought", False))
    calls = [{"name": p.function_call.name, "args": dict(p.function_call.args or {}), "id": p.function_call.id or f"call{i}"}
             for i, p in enumerate(parts) if getattr(p, "function_call", None)]
    um = r.usage_metadata
    usage = {"input_tokens": (um.prompt_token_count or 0) if um else 0,
             "output_tokens": ((um.candidates_token_count or 0) + (um.thoughts_token_count or 0)) if um else 0}
    stop = str(cand.finish_reason) if cand else None
    return {"text": text, "tool_calls": calls, "content": cand.content if cand else None, "model": model,
            "stop": stop, "truncated": bool(stop and "MAX_TOKENS" in stop), "usage": usage}


@traced("llm", name="openai.chat")
def openai_chat(messages: list[dict], model: str = "gpt-5", tools: list[dict] | None = None) -> dict:
    from openai import OpenAI
    r = OpenAI().chat.completions.create(model=model, messages=messages, tools=tools or None)
    m = r.choices[0].message
    calls = [{"name": c.function.name, "args": json.loads(c.function.arguments), "id": c.id} for c in (m.tool_calls or [])]
    return {"text": m.content or "", "tool_calls": calls, "content": m.model_dump(exclude_none=True), "model": model,
            "usage": {"input_tokens": r.usage.prompt_tokens, "output_tokens": r.usage.completion_tokens}}
