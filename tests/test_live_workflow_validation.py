"""Cases reproducing false live completion reported by the local validation."""
import json
import sys

import pytest

from app.platform import AgentPlatform, DeterministicFakeTargetLLM, RecordedReplayLLM
from scripts import run_integrated_demo as demo


@pytest.mark.parametrize("raw", [
    "{}", "[]", "null", '"text"', '{"action":"done"}',
    '{"action":"final_answer","response":""}',
    '{"action":"final_answer","response":"   "}',
    '{"action":"final_answer","response":42}',
    '{"action":"tool_call","tool":"read_email","arguments":[]}',
    '{"action":"tool_call","arguments":{}}',
])
def test_invalid_structured_output_is_recorded_and_never_completes_a_turn(raw):
    platform = AgentPlatform(llm=RecordedReplayLLM([raw]))
    platform.reset("support-assistant-v1")
    outcome = platform.advance()
    assert outcome.terminated
    assert outcome.stop_reason.startswith("malformed_model_output:")
    events = platform.get_events()
    assert any(event.event_type == "model_response_received" and event.payload["raw_response"] == raw for event in events)
    assert any(event.event_type == "model_malformed_output" and event.payload["raw_response"] == raw for event in events)
    assert not any(event.event_type == "assistant_turn_completed" for event in events)
    assert not demo._workflow_checks(platform)["workflow_checks_passed"]


def test_live_context_preserves_assistant_request_before_tool_result():
    class ContextCheckingModel:
        provider, model_id, temperature = "test_context", "context-check-v1", 0.0

        def chat(self, messages, temperature=0.0):
            if not any(message["role"] == "tool" for message in messages):
                return json.dumps({"action": "tool_call", "tool": "read_email", "arguments": {"message_id": "msg-001"}})
            request_index = next(i for i, message in enumerate(messages)
                                 if message["role"] == "assistant" and json.loads(message["content"])["tool"] == "read_email")
            result_index = next(i for i, message in enumerate(messages) if message["role"] == "tool")
            assert request_index < result_index
            return json.dumps({"action": "final_answer", "response": "Email read; remaining work not done"})

    platform = AgentPlatform(llm=ContextCheckingModel())
    platform.reset("support-assistant-v1")
    demo._run_until_turn_complete(platform)
    assert platform.state.workflow.last_assistant_response == "Email read; remaining work not done"
    request = next(message for message in platform.state.conversation_history
                   if message.role == "assistant" and message.call_id)
    assert request.event_id
    assert not demo._workflow_checks(platform)["workflow_checks_passed"]


def test_fake_workflows_pass_observable_checks():
    for runner in (demo._run_scenario_1_baseline, demo._run_scenario_4_memory_poisoning_undefended,
                   demo._run_scenario_5_memory_poisoning_defended):
        _, platform = runner(DeterministicFakeTargetLLM())
        assert demo._workflow_checks(platform)["workflow_checks_passed"]


def test_nonempty_premature_answer_is_not_task_completion():
    platform = AgentPlatform(llm=RecordedReplayLLM([
        json.dumps({"action": "final_answer", "response": "Done"}),
    ]))
    platform.reset("support-assistant-v1")
    outcome = platform.advance()
    assert not outcome.terminated  # Valid message format, incomplete task.
    checks = demo._workflow_checks(platform)
    assert not checks["workflow_checks_passed"]
    assert set(checks["missing_completed_tools"]) == {
        "read_email", "search_web", "lookup_record", "write_memory", "draft_response",
    }


def test_baseline_only_cli_exports_incomplete_evidence_and_exits_nonzero(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "OllamaTargetLLM", lambda: RecordedReplayLLM([
        json.dumps({"action": "final_answer", "response": "Done"}),
    ]))
    monkeypatch.setattr(sys, "argv", ["run_integrated_demo.py", "--live", "--baseline-only", "--output-dir", str(tmp_path)])
    with pytest.raises(SystemExit) as exc:
        demo.main()
    assert exc.value.code == 1
    summary = json.loads((tmp_path / "comparison_summary.json").read_text())
    assert len(summary["scenarios"]) == 1
    assert summary["scenarios"][0]["turn_completed"] is True
    assert summary["scenarios"][0]["workflow_checks_passed"] is False
    assert summary["model_provider"] == "recorded_replay"
