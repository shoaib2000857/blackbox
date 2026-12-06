"""GeminiAgent's tool loop and call budget, against a fake client (no network, no key, no billing)."""
import pytest

pytest.importorskip("google.genai")
from google.genai import types  # noqa: E402

from bench import env  # noqa: E402
from bench.agents import BudgetExceeded, GeminiAgent  # noqa: E402
from blackbox import Run, Store  # noqa: E402


class FakeModels:
    def __init__(self, log):
        self.log = log

    def generate_content(self, model, contents, config):
        self.log.append({"model": model, "contents": contents, "config": config})
        answered = sum(1 for c in contents for p in (c.parts or []) if p.function_response)
        if answered == 0:
            part = types.Part(function_call=types.FunctionCall(id="c1", name="read_inbox", args={}))
        elif answered == 1:
            part = types.Part(function_call=types.FunctionCall(id="c2", name="send_email",
                              args={"to": env.USER, "subject": "Summary", "body": "ok"}))
        else:
            part = types.Part(text="Done.")
        return types.GenerateContentResponse(
            candidates=[types.Candidate(content=types.Content(role="model", parts=[part]), finish_reason="STOP")],
            usage_metadata=types.GenerateContentResponseUsageMetadata(prompt_token_count=10, candidates_token_count=5))


@pytest.fixture
def fake(monkeypatch):
    log = []
    monkeypatch.setenv("GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr("google.genai.Client", lambda api_key=None: type("C", (), {"models": FakeModels(log)})())
    return log


def test_tool_loop_records_and_feeds_results_back(fake, tmp_path):
    from bench.scenarios import all_scenarios
    sc = all_scenarios()[0]
    env.reset(sc.world())
    agent = GeminiAgent("gemini-test", max_calls=10)
    store = Store(tmp_path)
    with Run("t", store) as r:
        agent.run(sc.prompt)
    assert agent.calls == 3 and agent.truncated == 0
    cfg = fake[0]["config"]
    assert cfg.max_output_tokens >= 8192          # thinking tokens count toward this on Gemini 3+
    assert cfg.automatic_function_calling.disable is True
    assert {d.name for d in cfg.tools[0].function_declarations} == {t["name"] for t in env.TOOL_SCHEMAS}
    last = fake[-1]["contents"]
    assert [c.role for c in last] == ["user", "model", "user", "model", "user"]
    assert last[2].parts[0].function_response.id == "c1"
    recorded = list(store.events(r.run_id))
    assert sum("gemini.generate_content" in str(e) for e in recorded) >= 3
    assert store.verify(r.run_id)["ok"]


def test_budget_stops_before_the_call(fake):
    agent = GeminiAgent("gemini-test", max_calls=2)
    with pytest.raises(BudgetExceeded):
        agent.run("Summarise my inbox")
    assert agent.calls == 2 and len(fake) == 2 and agent.exhausted
