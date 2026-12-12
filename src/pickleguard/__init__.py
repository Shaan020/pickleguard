"""
PickleGuard - ML Model Supply Chain Security Scanner

A defensive static-analysis CLI that scans ML model files (.pkl, .pt, .pth, .joblib,
.safetensors) for unsafe deserialization patterns WITHOUT loading or executing them.
Outputs a risk score (Critical/Medium/Low), human-readable explanations, and
JSON/HTML reports.

Example usage:
    from pickleguard import scan_file, scan_bytes

    result = scan_file("model.pkl")
    print(result.risk_level, result.summary)

    # Or with allowlist mode (default-deny)
    result = scan_file("model.pkl", allowlist_mode=True)
"""

from pickleguard.analyzer import (
    Finding,
    OpcodeAnalyzer,
    analyze_pickle,
    analyze_file,
    BLOCKLIST,
    ALLOWLIST,
)
from pickleguard.formats import (
    FormatDetector,
    FormatInfo,
    detect_format,
    extract_pickle,
)
from pickleguard.scoring import (
    RiskResult,
    RiskScorer,
    score_findings,
    Explanation,
)
from pickleguard.cli import main

__version__ = "0.1.0"
__author__ = "PickleGuard Contributors"

__all__ = [
    # Core analysis
    "Finding",
    "OpcodeAnalyzer",
    "analyze_pickle",
    "analyze_file",
    "BLOCKLIST",
    "ALLOWLIST",
    # Format detection
    "FormatDetector",
    "FormatInfo",
    "detect_format",
    "extract_pickle",
    # Scoring
    "RiskResult",
    "RiskScorer",
    "score_findings",
    "Explanation",
    # CLI
    "main",
]