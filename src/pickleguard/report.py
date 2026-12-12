"""
HTML Report Generation

Generates a standalone HTML report from scan results.
"""

from typing import Optional
from pickleguard.scoring import RiskResult


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PickleGuard Security Scan Report</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #fafafa;
        }
        h1 { color: #1a1a1a; border-bottom: 2px solid #e0e0e0; padding-bottom: 10px; }
        h2 { color: #333; margin-top: 30px; }
        h3 { color: #444; }

        .summary-cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin: 20px 0;
        }
        .card {
            background: white;
            border-radius: 8px;
            padding: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            border-left: 4px solid #ccc;
        }
        .card.critical { border-left-color: #dc3545; }
        .card.high { border-left-color: #fd7e14; }
        .card.medium { border-left-color: #ffc107; }
        .card.low { border-left-color: #17a2b8; }
        .card.safe { border-left-color: #28a745; }
        .card.error { border-left-color: #6c757d; }
        .card h3 { margin: 0 0 8px 0; font-size: 14px; text-transform: uppercase; color: #666; }
        .card .value { font-size: 32px; font-weight: bold; color: #1a1a1a; }

        .file-result {
            background: white;
            border-radius: 8px;
            margin: 16px 0;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            overflow: hidden;
            border-left: 4px solid #ccc;
        }
        .file-result.critical { border-left-color: #dc3545; }
        .file-result.high { border-left-color: #fd7e14; }
        .file-result.medium { border-left-color: #ffc107; }
        .file-result.low { border-left-color: #17a2b8; }
        .file-result.safe { border-left-color: #28a745; }
        .file-result.error { border-left-color: #6c757d; }

        .file-header {
            padding: 16px 20px;
            background: #f8f9fa;
            border-bottom: 1px solid #e0e0e0;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }
        .file-header h3 { margin: 0; font-size: 16px; }
        .file-meta { font-size: 13px; color: #666; }
        .risk-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 16px;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
        }
        .risk-badge.critical { background: #f8d7da; color: #721c24; }
        .risk-badge.high { background: #ffe8cc; color: #9a4b00; }
        .risk-badge.medium { background: #fff3cd; color: #856404; }
        .risk-badge.low { background: #d1ecf1; color: #0c5460; }
        .risk-badge.safe { background: #d4edda; color: #155724; }
        .risk-badge.error { background: #e2e3e5; color: #383d41; }

        .file-content { padding: 20px; }
        .section { margin: 16px 0; }
        .section h4 { margin: 0 0 8px 0; color: #333; }

        .finding {
            background: #f8f9fa;
            border-radius: 6px;
            padding: 12px 16px;
            margin: 8px 0;
            border-left: 3px solid #ccc;
        }
        .finding.critical { border-left-color: #dc3545; }
        .finding.high { border-left-color: #fd7e14; }
        .finding.medium { border-left-color: #ffc107; }
        .finding.low { border-left-color: #17a2b8; }
        .finding.info { border-left-color: #6c757d; }

        .finding-header {
            display: flex;
            justify-content: space-between;
            margin-bottom: 8px;
            font-size: 14px;
        }
        .finding-opcode { font-family: monospace; font-weight: bold; }
        .finding-position { color: #666; font-family: monospace; }
        .finding-callable { color: #333; font-family: monospace; }
        .finding-reason { color: #444; font-size: 13px; }
        .finding-remediation {
            background: #e7f3ff;
            border-left: 3px solid #007bff;
            padding: 8px 12px;
            margin-top: 8px;
            border-radius: 0 6px 6px 0;
            font-size: 13px;
        }
        .finding-remediation strong { color: #0056b3; }

        .explanation {
            background: #f0f4f8;
            border-radius: 6px;
            padding: 12px 16px;
            margin: 8px 0;
        }
        .explanation-title { font-weight: 600; margin-bottom: 4px; }
        .explanation-details { color: #444; font-size: 14px; }
        .explanation-remediation {
            margin-top: 8px;
            padding-top: 8px;
            border-top: 1px solid #d0d8e0;
            color: #2c5282;
        }

        table { width: 100%; border-collapse: collapse; margin: 16px 0; }
        th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #e0e0e0; }
        th { background: #f8f9fa; font-weight: 600; color: #333; }
        tr:hover { background: #f8f9fa; }

        .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #e0e0e0; color: #666; font-size: 13px; text-align: center; }

        @media (max-width: 600px) {
            body { padding: 12px; }
            .file-header { flex-direction: column; align-items: flex-start; }
            .summary-cards { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <h1>🛡️ PickleGuard Security Scan Report</h1>

    <div class="summary-cards">
        <div class="card {{overall_risk}}">
            <h3>Overall Risk</h3>
            <div class="value">{{overall_risk | upper}}</div>
        </div>
        <div class="card">
            <h3>Files Scanned</h3>
            <div class="value">{{total_files}}</div>
        </div>
        <div class="card">
            <h3>Critical Findings</h3>
            <div class="value">{{critical_count}}</div>
        </div>
        <div class="card">
            <h3>High Findings</h3>
            <div class="value">{{high_count}}</div>
        </div>
    </div>

    {% for result in results %}
    <div class="file-result {{result.risk_level}}">
        <div class="file-header">
            <div>
                <h3>{{result.file_path}}</h3>
                <div class="file-meta">
                    Format: {{result.format_info}} | Score: {{result.score}}
                </div>
            </div>
            <span class="risk-badge {{result.risk_level}}">{{result.risk_level}}</span>
        </div>

        <div class="file-content">
            <div class="section">
                <h4>Summary</h4>
                <p>{{result.summary}}</p>
            </div>

            {% if result.findings %}
            <div class="section">
                <h4>Findings ({{result.findings | length}})</h4>
                {% for finding in result.findings %}
                <div class="finding {{finding.severity}}">
                    <div class="finding-header">
                        <span class="finding-opcode">{{finding.opcode}}</span>
                        <span class="finding-position">pos {{finding.position}}</span>
                    </div>
                    <div class="finding-callable">{{finding.module}}.{{finding.name}}</div>
                    <div class="finding-reason">{{finding.reason}}</div>
                </div>
                {% endfor %}
            </div>
            {% endif %}

            <div class="section">
                <h4>Explanations</h4>
                {% for exp in result.explanations %}
                <div class="explanation">
                    <div class="explanation-title">{{exp.title}}</div>
                    <div class="explanation-details">{{exp.details}}</div>
                    {% if exp.remediation %}
                    <div class="explanation-remediation"><strong>Remediation:</strong> {{exp.remediation}}</div>
                    {% endif %}
                </div>
                {% endfor %}
            </div>
        </div>
    </div>
    {% endfor %}

    <div class="footer">
        Generated by PickleGuard v0.1.0 | ML Model Supply Chain Security Scanner
    </div>
</body>
</html>"""


def generate_html_report(results: list[RiskResult]) -> str:
    """
    Generate HTML report from scan results.

    Args:
        results: List of RiskResult objects.

    Returns:
        HTML string.
    """
    # Compute summary stats
    total_files = len(results)
    critical_count = sum(len([f for f in r.findings if f.severity == 'critical']) for r in results)
    high_count = sum(len([f for f in r.findings if f.severity == 'high']) for r in results)

    # Overall risk = worst across all files
    risk_order = {'safe': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4, 'error': 0}
    overall_risk = max(results, key=lambda r: risk_order.get(r.risk_level, 0)).risk_level if results else 'safe'

    # Simple template rendering (no external deps beyond jinja2 which is in pyproject.toml)
    # We'll do a simple string replacement for now to avoid jinja2 dependency issues
    # But since jinja2 IS in pyproject.toml, let's use it properly

    try:
        from jinja2 import Template
        template = Template(HTML_TEMPLATE)
        return template.render(
            results=results,
            total_files=total_files,
            critical_count=critical_count,
            high_count=high_count,
            overall_risk=overall_risk,
        )
    except ImportError:
        # Fallback: simple string replacement
        return _simple_render(results, total_files, critical_count, high_count, overall_risk)


def _simple_render(
    results: list[RiskResult],
    total_files: int,
    critical_count: int,
    high_count: int,
    overall_risk: str,
) -> str:
    """Fallback renderer without jinja2."""
    html = HTML_TEMPLATE.replace('{{total_files}}', str(total_files))
    html = html.replace('{{critical_count}}', str(critical_count))
    html = html.replace('{{high_count}}', str(high_count))
    html = html.replace('{{overall_risk}}', overall_risk)
    html = html.replace('{{overall_risk | upper}}', overall_risk.upper())

    # Render results
    results_html = []
    for r in results:
        result_html = f'''
        <div class="file-result {r.risk_level}">
            <div class="file-header">
                <div>
                    <h3>{r.file_path}</h3>
                    <div class="file-meta">Format: {r.format_info} | Score: {r.score}</div>
                </div>
                <span class="risk-badge {r.risk_level}">{r.risk_level}</span>
            </div>
            <div class="file-content">
                <div class="section"><h4>Summary</h4><p>{r.summary}</p></div>
        '''

        if r.findings:
            result_html += '<div class="section"><h4>Findings</h4>'
            for f in r.findings:
                result_html += f'''
                <div class="finding {f.severity}">
                    <div class="finding-header">
                        <span class="finding-opcode">{f.opcode}</span>
                        <span class="finding-position">pos {f.position}</span>
                    </div>
                    <div class="finding-callable">{f.module}.{f.name}</div>
                    <div class="finding-reason">{f.reason}</div>
                </div>
                '''
            result_html += '</div>'

        result_html += '<div class="section"><h4>Explanations</h4>'
        for exp in r.explanations:
            result_html += f'''
            <div class="explanation">
                <div class="explanation-title">{exp.title}</div>
                <div class="explanation-details">{exp.details}</div>
                {'<div class="explanation-remediation"><strong>Remediation:</strong> ' + exp.remediation + '</div>' if exp.remediation else ''}
            </div>
            '''
        result_html += '</div></div></div>'
        results_html.append(result_html)

    html = html.replace('{% for result in results %}{{result.file_path}}{% endfor %}', ''.join(results_html))
    # Remove jinja2 template tags that weren't replaced
    import re
    html = re.sub(r'\{%.*?%\}', '', html)
    html = re.sub(r'\{\{.*?\}\}', '', html)

    return html