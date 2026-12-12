"""
Command-Line Interface for PickleGuard

Minimal CLI to test the analyzer end-to-end.
Supports scanning single files or directories.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from pickleguard.formats import FormatDetector, detect_format, extract_pickle
from pickleguard.analyzer import analyze_pickle, analyze_file, OpcodeAnalyzer
from pickleguard.scoring import score_findings, RiskResult


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog='pickleguard',
        description='ML Model Supply Chain Security Scanner - Static analysis for pickle-based model files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  pickleguard model.pkl                    # Scan a single file
  pickleguard models/                      # Scan all pickle files in directory
  pickleguard model.pkl --allowlist        # Use default-deny (allowlist) mode
  pickleguard model.pkl --json             # Output JSON report
  pickleguard model.pkl --html report.html # Generate HTML report
        """
    )

    parser.add_argument(
        'path',
        nargs='?',
        help='File or directory to scan',
    )

    parser.add_argument(
        '-a', '--allowlist',
        action='store_true',
        help='Enable default-deny mode (only allowlisted callables permitted)',
    )

    parser.add_argument(
        '-b', '--blocklist',
        action='store_true',
        help='Use blocklist mode (default) - only flag known dangerous callables',
    )

    parser.add_argument(
        '--json',
        action='store_true',
        help='Output results as JSON',
    )

    parser.add_argument(
        '--html',
        metavar='FILE',
        help='Generate HTML report to specified file',
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Verbose output (show all findings)',
    )

    parser.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='Quiet mode - only show risk level',
    )

    parser.add_argument(
        '--recursive', '-r',
        action='store_true',
        help='Recursively scan directories',
    )

    parser.add_argument(
        '--ext',
        nargs='+',
        default=['.pkl', '.pickle', '.pt', '.pth', '.joblib'],
        help='File extensions to scan (default: .pkl .pickle .pt .pth .joblib)',
    )

    parser.add_argument(
        '--version',
        action='version',
        version='PickleGuard 0.1.0',
    )

    return parser


def scan_file(
    file_path: Path,
    allowlist_mode: bool = False,
    verbose: bool = False,
    quiet: bool = False,
) -> RiskResult:
    """
    Scan a single file and return RiskResult.

    Handles format detection and pickle extraction automatically.
    """
    # Detect format
    format_info = detect_format(file_path)
    pickle_bytes, format_info = extract_pickle(file_path)

    if not pickle_bytes:
        # Not a pickle or extraction failed
        from pickleguard.scoring import RiskResult, Explanation
        return RiskResult(
            risk_level='error',
            score=0,
            findings=[],
            summary=f'Could not extract pickle from {file_path}: {format_info.error or "unknown format"}',
            explanations=[Explanation(
                title='Format Error',
                details=f'File format: {format_info.format_type}. {format_info.error or "No pickle stream found."}',
                remediation='Ensure file is a valid pickle or pickle-containing format (.pkl, .pt, .pth, .joblib).',
            )],
            file_path=str(file_path),
            format_info=format_info.format_type,
        )

    # Analyze
    findings = analyze_pickle(pickle_bytes, allowlist_mode=allowlist_mode)

    # Score
    result = score_findings(findings, allowlist_mode, str(file_path), format_info.format_type)
    return result


def scan_directory(
    dir_path: Path,
    extensions: list[str],
    recursive: bool,
    allowlist_mode: bool,
    verbose: bool,
    quiet: bool,
) -> list[RiskResult]:
    """Scan all matching files in a directory."""
    results = []
    pattern = '**/*' if recursive else '*'

    for ext in extensions:
        for file_path in dir_path.glob(pattern + ext):
            if file_path.is_file():
                result = scan_file(file_path, allowlist_mode, verbose, quiet)
                results.append(result)

    return results


def print_result(result: RiskResult, verbose: bool = False, quiet: bool = False) -> None:
    """Print a single result to console."""
    if quiet:
        print(f"{result.risk_level.upper()}: {result.file_path}")
        return

    # Color codes for terminal
    colors = {
        'critical': '\033[91m',   # Red
        'high': '\033[93m',       # Yellow
        'medium': '\033[33m',     # Orange
        'low': '\033[36m',        # Cyan
        'safe': '\033[92m',       # Green
        'error': '\033[91m',      # Red
        'reset': '\033[0m',
    }

    color = colors.get(result.risk_level, '')
    reset = colors['reset']

    print(f"\n{color}{'=' * 60}{reset}")
    print(f"{color}File: {result.file_path}{reset}")
    print(f"{color}Format: {result.format_info}{reset}")
    print(f"{color}Risk Level: {result.risk_level.upper()} (Score: {result.score}){reset}")
    print(f"{color}Summary: {result.summary}{reset}")
    print(f"{color}{'=' * 60}{reset}")

    if verbose or result.risk_level in ('critical', 'high', 'medium'):
        for finding in result.findings:
            print(f"  [{finding.severity.upper()}] {finding.opcode} {finding.module}.{finding.name} @ pos {finding.position}")
            print(f"    Reason: {finding.reason}")

    # Print explanations
    for exp in result.explanations:
        print(f"\n  {exp.title}")
        print(f"  {exp.details}")
        if exp.remediation:
            print(f"  -> {exp.remediation}")


def write_json_report(results: list[RiskResult], output_file: Optional[str] = None) -> None:
    """Write results as JSON."""
    data = []
    for r in results:
        data.append({
            'file': r.file_path,
            'format': r.format_info,
            'risk_level': r.risk_level,
            'score': r.score,
            'summary': r.summary,
            'findings': [
                {
                    'opcode': f.opcode,
                    'position': f.position,
                    'module': f.module,
                    'name': f.name,
                    'severity': f.severity,
                    'reason': f.reason,
                }
                for f in r.findings
            ],
            'explanations': [
                {
                    'title': e.title,
                    'details': e.details,
                    'remediation': e.remediation,
                }
                for e in r.explanations
            ],
        })

    json_str = json.dumps(data, indent=2)
    if output_file:
        with open(output_file, 'w') as f:
            f.write(json_str)
    else:
        print(json_str)


def write_html_report(results: list[RiskResult], output_file: str) -> None:
    """Generate HTML report."""
    from pickleguard.report import generate_html_report
    html = generate_html_report(results)
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html)
    print(f"HTML report written to {output_file}")


def main(argv: Optional[list[str]] = None) -> int:
    """Main CLI entry point."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if not args.path:
        parser.print_help()
        return 1

    path = Path(args.path)

    # Determine mode
    allowlist_mode = args.allowlist
    if args.blocklist:
        allowlist_mode = False

    if not path.exists():
        print(f"Error: Path not found: {path}", file=sys.stderr)
        return 1

    # Scan
    if path.is_file():
        results = [scan_file(path, allowlist_mode, args.verbose, args.quiet)]
    else:
        results = scan_directory(
            path, args.ext, args.recursive, allowlist_mode, args.verbose, args.quiet
        )

    # Output
    if args.json:
        write_json_report(results)
    elif args.html:
        write_html_report(results, args.html)
    else:
        for result in results:
            print_result(result, args.verbose, args.quiet)

    # Exit code based on worst risk level
    risk_order = {'safe': 0, 'low': 0, 'medium': 1, 'high': 2, 'critical': 3, 'error': 1}
    max_risk = max(risk_order.get(r.risk_level, 0) for r in results)
    return max_risk


if __name__ == '__main__':
    sys.exit(main())