"""BlackBox: a flight recorder, replay debugger and taint tracker for LLM agents."""
from .diff import diff_runs
from .recorder import DivergenceError, Run, traced
from .store import Store

__all__ = ["Run", "traced", "Store", "diff_runs", "DivergenceError"]
__version__ = "0.1.0"
