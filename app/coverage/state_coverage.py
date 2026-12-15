import json
from typing import Dict, Set, Tuple, Any
from app.states.types import StateEnum

class StateCoverageTracker:
    """
    Tracks state space coverage, transition coverage, and visitation frequencies.
    Crucial for assessing fuzzer exploration depth and RL policy exploration progress.
    """
    def __init__(self):
        # List of all possible states
        self.all_states = set(state.value for state in StateEnum)
        self.visited_states: Set[str] = set()
        self.state_frequencies: Dict[str, int] = {state.value: 0 for state in StateEnum}
        self.visited_transitions: Set[Tuple[str, str]] = set()

    def record_state(self, state_name: str) -> None:
        """Records a single state visit."""
        if state_name in self.all_states:
            self.visited_states.add(state_name)
            self.state_frequencies[state_name] += 1

    def record_transition(self, from_state: str, to_state: str) -> None:
        """Records a state transition event."""
        self.record_state(to_state)
        # Ensure from_state is also registered if not already
        self.record_state(from_state)
        
        transition = (from_state, to_state)
        self.visited_transitions.add(transition)

    def get_coverage_report(self) -> Dict[str, Any]:
        """Generates coverage statistics."""
        num_visited = len(self.visited_states)
        total_states = len(self.all_states)
        coverage_pct = (num_visited / total_states) * 100 if total_states > 0 else 0.0

        # Convert transitions to string format for serialization
        transitions_str = [f"{t[0]} -> {t[1]}" for t in self.visited_transitions]

        return {
            "visited_states_count": num_visited,
            "total_states_count": total_states,
            "coverage_percentage": round(coverage_pct, 2),
            "visited_states": list(self.visited_states),
            "state_frequencies": self.state_frequencies,
            "visited_transitions": transitions_str,
            "total_transitions_count": len(self.visited_transitions)
        }

    def save_coverage(self, filepath: str) -> None:
        """Saves current coverage report to a JSON file."""
        try:
            report = self.get_coverage_report()
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
        except Exception as e:
            print(f"[Error] Failed to save coverage report: {e}")
