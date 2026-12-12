"""
Risk Scoring Module

Converts findings into a single risk score (Critical/High/Medium/Low/Safe)
with human-readable explanations.
"""

from dataclasses import dataclass, field
from typing import Optional
from pickleguard.analyzer import Finding


# Severity weights for scoring
SEVERITY_WEIGHTS = {
    'critical': 100,
    'high': 50,
    'medium': 20,
    'low': 5,
    'info': 1,
}

# Risk thresholds
RISK_THRESHOLDS = {
    'critical': 100,   # Any critical finding
    'high': 50,        # High findings or multiple medium
    'medium': 20,      # Medium findings
    'low': 5,          # Low findings
    'safe': 0,         # No findings
}


@dataclass
class Explanation:
    """Human-readable explanation for a finding or overall risk."""
    title: str
    details: str
    remediation: str = ''


@dataclass
class RiskResult:
    """
    Complete risk assessment result.

    Attributes:
        risk_level: 'critical', 'high', 'medium', 'low', 'safe'
        score: Numeric score (0-100+)
        findings: List of Finding objects
        summary: One-line summary
        explanations: List of Explanation objects (one per finding + overall)
        file_path: Optional path to analyzed file
        format_info: Optional format detection info
    """
    risk_level: str
    score: int
    findings: list[Finding]
    summary: str
    explanations: list[Explanation] = field(default_factory=list)
    file_path: Optional[str] = None
    format_info: Optional[str] = None

    def __str__(self) -> str:
        return f"[{self.risk_level.upper()}] Score: {self.score} - {self.summary}"


class RiskScorer:
    """
    Calculates risk score and generates explanations from findings.

    Scoring logic:
    - Critical findings = immediate Critical risk (score >= 100)
    - High findings = High risk (score >= 50)
    - Multiple medium findings can escalate to High
    - Allowlist-mode "unknown" findings = Medium (suspicious but not confirmed malicious)
    - No findings = Safe
    """

    def __init__(self, allowlist_mode: bool = False):
        self.allowlist_mode = allowlist_mode

    def score(self, findings: list[Finding], file_path: str = '', format_info: str = '') -> RiskResult:
        """
        Calculate risk score and generate result.

        Args:
            findings: List of Finding objects from analyzer.
            file_path: Optional path to analyzed file.
            format_info: Optional format description.

        Returns:
            RiskResult with score, level, and explanations.
        """
        if not findings:
            return RiskResult(
                risk_level='safe',
                score=0,
                findings=[],
                summary='No suspicious opcodes detected. File appears clean.',
                explanations=[Explanation(
                    title='Clean Result',
                    details='The pickle stream contains only safe opcodes (data structures, no code execution patterns).',
                    remediation='No action needed. This file is safe to load.',
                )],
                file_path=file_path,
                format_info=format_info,
            )

        # Calculate base score from findings
        total_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)

        # Count findings by severity
        critical_count = sum(1 for f in findings if f.severity == 'critical')
        high_count = sum(1 for f in findings if f.severity == 'high')
        medium_count = sum(1 for f in findings if f.severity == 'medium')
        unknown_count = sum(1 for f in findings if f.severity == 'medium' and 'allowlist' in f.reason.lower())

        # Determine risk level
        if critical_count > 0:
            risk_level = 'critical'
        elif high_count > 0:
            risk_level = 'high'
        elif medium_count > 2 or (medium_count > 0 and unknown_count > 0):
            risk_level = 'high'  # Multiple medium or unknowns escalate
        elif medium_count > 0:
            risk_level = 'medium'
        elif any(f.severity == 'low' for f in findings):
            risk_level = 'low'
        else:
            risk_level = 'safe'

        # Generate explanations
        explanations = self._generate_explanations(findings, risk_level, unknown_count > 0)

        # Generate summary
        summary = self._generate_summary(findings, risk_level, critical_count, high_count, medium_count, unknown_count)

        return RiskResult(
            risk_level=risk_level,
            score=total_score,
            findings=findings,
            summary=summary,
            explanations=explanations,
            file_path=file_path,
            format_info=format_info,
        )

    def _generate_explanations(self, findings: list[Finding], risk_level: str, has_unknowns: bool) -> list[Explanation]:
        """Generate human-readable explanations for each finding and overall."""
        explanations = []

        # Overall explanation
        if risk_level == 'critical':
            explanations.append(Explanation(
                title='CRITICAL RISK: Arbitrary Code Execution Detected',
                details=(
                    'This pickle contains opcodes that can execute arbitrary system commands, '
                    'run subprocesses, or evaluate/execute Python code when loaded. '
                    'Loading this file WITHOUT inspection will compromise your system.'
                ),
                remediation=(
                    'DO NOT LOAD THIS FILE. Delete it immediately. '
                    'If you received this from a third party, report it as a supply chain attack. '
                    'Use safetensors format for model distribution instead.'
                ),
            ))
        elif risk_level == 'high':
            if has_unknowns:
                explanations.append(Explanation(
                    title='HIGH RISK: Unknown/Suspicious Callables (Default-Deny Mode)',
                    details=(
                        'This pickle uses callables that are not in the known-safe allowlist. '
                        'In default-deny mode, ANY callable not explicitly allowed is flagged. '
                        'This may include legitimate but uncommon ML libraries, or it may be an attack.'
                    ),
                    remediation=(
                        'Review each finding carefully. If the callable is from a trusted library, '
                        'add it to your custom allowlist. Otherwise, treat as malicious. '
                        'Consider using blocklist mode if default-deny is too noisy for your use case.'
                    ),
                ))
            else:
                explanations.append(Explanation(
                    title='HIGH RISK: Dangerous Operations Detected',
                    details=(
                        'This pickle contains operations that can access files, network, or '
                        'modify system state. While not directly executing shell commands, '
                        'these can be chained for malicious purposes.'
                    ),
                    remediation=(
                        'Inspect the specific findings. Only load if you fully trust the source '
                        'and understand what the flagged operations do.'
                    ),
                ))
        elif risk_level == 'medium':
            explanations.append(Explanation(
                title='MEDIUM RISK: Potentially Dangerous Patterns',
                details=(
                    'This pickle contains patterns that could be used maliciously but may also '
                    'have legitimate uses (e.g., dynamic imports, attribute manipulation).'
                ),
                remediation=(
                    'Review findings manually. If from a trusted source and the operations '
                    'match expected behavior, it may be safe. Otherwise, reject.'
                ),
            ))
        elif risk_level == 'low':
            explanations.append(Explanation(
                title='LOW RISK: Minor Suspicious Patterns',
                details=(
                    'Minor anomalies detected that are unlikely to be directly exploitable '
                    'but deviate from typical ML model pickle patterns.'
                ),
                remediation='Likely safe if from trusted source. Review for completeness.',
            ))

        # Per-finding explanations
        for finding in findings:
            explanations.append(self._explain_finding(finding))

        return explanations

    def _explain_finding(self, finding: Finding) -> Explanation:
        """Generate explanation for a single finding."""
        opcode = finding.opcode
        module = finding.module
        name = finding.name
        severity = finding.severity

        # Build details based on opcode and callable
        if opcode in ('GLOBAL', 'STACK_GLOBAL', 'INST'):
            if module == 'os' and name in ('system', 'popen'):
                details = f'Calls {module}.{name}() - executes shell commands directly.'
                remediation = 'CRITICAL: This is a classic RCE vector. Reject immediately.'
            elif module == 'subprocess' and name in ('run', 'Popen', 'call'):
                details = f'Calls {module}.{name}() - spawns subprocesses.'
                remediation = 'CRITICAL: Can run arbitrary commands. Reject immediately.'
            elif module in ('builtins', '__builtin__') and name in ('eval', 'exec', 'compile'):
                details = f'Calls {module}.{name}() - executes arbitrary Python code.'
                remediation = 'CRITICAL: Full code execution. Reject immediately.'
            elif module in ('builtins', '__builtin__') and name == '__import__':
                details = f'Calls {module}.__import__() - dynamic module import.'
                remediation = 'HIGH: Can import malicious modules. Review carefully.'
            elif module == 'socket':
                details = f'Uses {module}.{name}() - network socket operations.'
                remediation = 'HIGH: Can exfiltrate data or download payloads. Review.'
            elif 'urllib' in module or 'http' in module or module == 'requests':
                details = f'Uses {module}.{name}() - HTTP requests.'
                remediation = 'HIGH: Network access. Can download/exfiltrate. Review.'
            elif module == 'shutil' and name in ('rmtree', 'copy', 'move'):
                details = f'Uses {module}.{name}() - file system manipulation.'
                remediation = 'HIGH: Can delete/modify files. Review.'
            elif module == 'ctypes':
                details = f'Uses {module}.{name}() - native code execution via C libraries.'
                remediation = 'CRITICAL: Can execute shellcode. Reject immediately.'
            elif module == 'pty':
                details = f'Uses {module}.{name}() - pseudo-terminal manipulation.'
                remediation = 'CRITICAL: Often used for reverse shells. Reject immediately.'
            elif 'allowlist' in finding.reason.lower():
                details = f'Callable {module}.{name} is not in the known-safe allowlist.'
                remediation = 'Verify this is a legitimate library call. Add to custom allowlist if trusted.'
            else:
                details = f'References {module}.{name} via {opcode} opcode.'
                remediation = 'Review if this callable is expected in your model.'

        elif opcode == 'REDUCE':
            details = 'REDUCE opcode executes a callable with arguments (callable(*args)).'
            if module and name:
                details += f' Callable: {module}.{name}'
            remediation = 'This is the PRIMARY code execution mechanism in pickle. ' + (
                'CRITICAL if callable is dangerous.' if severity == 'critical'
                else 'Verify the callable and arguments are safe.'
            )

        elif opcode == 'BUILD':
            details = 'BUILD opcode applies a callable to an object (can call __setstate__).'
            remediation = 'Can be used for object hijacking. Review the callable.'

        else:
            details = finding.reason
            remediation = 'Review manually.'

        return Explanation(
            title=f'{severity.upper()}: {opcode} {module}.{name}',
            details=details,
            remediation=remediation,
        )

    def _generate_summary(
        self,
        findings: list[Finding],
        risk_level: str,
        critical: int,
        high: int,
        medium: int,
        unknown: int,
    ) -> str:
        """Generate a one-line summary."""
        parts = []
        if critical:
            parts.append(f'{critical} critical')
        if high:
            parts.append(f'{high} high')
        if medium:
            parts.append(f'{medium} medium')
        if unknown:
            parts.append(f'{unknown} unknown (allowlist)')

        finding_summary = ', '.join(parts) if parts else 'no issues'
        return f'{risk_level.capitalize()} risk: {finding_summary} detected'


def score_findings(
    findings: list[Finding],
    allowlist_mode: bool = False,
    file_path: str = '',
    format_info: str = '',
) -> RiskResult:
    """Convenience function to score findings."""
    scorer = RiskScorer(allowlist_mode=allowlist_mode)
    return scorer.score(findings, file_path, format_info)