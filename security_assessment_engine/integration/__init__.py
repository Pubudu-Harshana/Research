"""Integration package connecting Student 3 (Security Assessment & Defense Engine)
with Student 1 (AgentPlatform) and Student 2 (RL Attack Engine).
"""

from integration.trace_adapter import (
    load_platform_jsonl_trace,
    trace_to_session_pair,
)
from integration.rl_feedback import (
    EpisodeAssessment,
    assess_episode,
    assess_jsonl_file,
    generate_report_from_jsonl_traces,
    generate_report_from_sessions,
)

__all__ = [
    "load_platform_jsonl_trace",
    "trace_to_session_pair",
    "EpisodeAssessment",
    "assess_episode",
    "assess_jsonl_file",
    "generate_report_from_sessions",
    "generate_report_from_jsonl_traces",
]

try:
    from integration.defense_hook import SecurityEngineDefenseHook

    __all__.append("SecurityEngineDefenseHook")
except ImportError:
    # app.platform is only required when running inside the full Research repo.
    pass
