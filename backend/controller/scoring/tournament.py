# decision_engine/tournament.py
import random

from backend.core.event import Event

def evaluate_threat(process_id: int, event: Event) -> float:
    """Compute a synthetic 'threat score'."""
    score = 0.2
    # Score the threat

    # simulate model variation
    noise = random.uniform(-0.1, 0.1)
    return min(max(score + noise, 0), 1)
