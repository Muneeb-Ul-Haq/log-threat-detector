"""log-threat-detector: SOC-style triage for access and auth logs."""

from .detectors import Finding, run_all
from .parsers import Event, parse_line, parse_lines

__version__ = "0.1.0"

__all__ = ["Event", "Finding", "parse_line", "parse_lines", "run_all", "__version__"]
