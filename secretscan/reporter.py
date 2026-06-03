"""Report generation for SecretScan-CLI findings."""

import json
import os
import sys
from datetime import datetime
from typing import Optional, List
from pathlib import Path

from .scanner import ScanResult, Finding
from .utils import Colors, colorize, mask_secret, truncate_secret


class Reporter:
    """Generates reports from scan results in multiple formats."""

    def __init__(self, result: ScanResult):
        self.result = result

    def to_terminal(self) -> str:
        """Generate a colored terminal output."""
        if not self.result.findings:
            return self._format_clean_output()

        lines = []
        lines.append("")
        lines.append(colorize("=" * 70, Colors.BOLD))
        lines.append(colorize("  SecretScan-CLI - Secret Detection Report", Colors.BOLD + Colors.CYAN))
        lines.append(colorize("=" * 70, Colors.BOLD))
        lines.append(f"  Scan Path    : {self.result.scan_path}")
        lines.append(f"  Files Scanned: {self.result.files_scanned}")
        lines.append(f"  Files Skipped: {self.result.files_skipped}")
        lines.append(f"  Duration     : {self.result.duration_seconds}s")
        lines.append(f"  Total Findings: {self.result.total_findings}")
        lines.append("")

        # Severity summary
        severity_colors = {
            "critical": Colors.RED,
            "high": Colors.MAGENTA,
            "medium": Colors.YELLOW,
            "low": Colors.BLUE,
        }

        if self.result.critical_count > 0:
            lines.append(colorize(f"  🔴 CRITICAL: {self.result.critical_count}", Colors.RED + Colors.BOLD))
        if self.result.high_count > 0:
            lines.append(colorize(f"  🟣 HIGH     : {self.result.high_count}", Colors.MAGENTA))
        if self.result.medium_count > 0:
            lines.append(colorize(f"  🟡 MEDIUM   : {self.result.medium_count}", Colors.YELLOW))
        if self.result.low_count > 0:
            lines.append(colorize(f"  🔵 LOW      : {self.result.low_count}", Colors.BLUE))
        lines.append("")

        # Group findings by severity
        for severity in ["critical", "high", "medium", "low"]:
            findings = [f for f in self.result.findings if f.severity == severity]
            if not findings:
                continue

            color = severity_colors.get(severity, Colors.WHITE)
            lines.append(colorize(f"  ── {severity.upper()} ({len(findings)} findings) ──", color + Colors.BOLD))

            for finding in findings:
                lines.append(f"    📄 {finding.file_path}:{finding.line_number}")
                lines.append(f"       Rule: {finding.rule_id} - {finding.description}")
                lines.append(f"       Secret: {mask_secret(finding.secret)}")
                if finding.match_content:
                    lines.append(f"       Context: {truncate_secret(finding.match_content, 100)}")
                lines.append("")

        # Errors
        if self.result.errors:
            lines.append(colorize("  ── ERRORS ──", Colors.RED))
            for error in self.result.errors:
                lines.append(f"    ❌ {error}")
            lines.append("")

        lines.append(colorize("=" * 70, Colors.BOLD))
        if self.result.critical_count > 0:
            lines.append(colorize(
                "  ⚠️  WARNING: Critical secrets found! Review and rotate immediately.",
                Colors.RED + Colors.BOLD
            ))
        lines.append(colorize("=" * 70, Colors.BOLD))
        lines.append("")

        return "\n".join(lines)

    def _format_clean_output(self) -> str:
        """Format output when no secrets found."""
        lines = []
        lines.append("")
        lines.append(colorize("=" * 60, Colors.BOLD))
        lines.append(colorize("  SecretScan-CLI - Scan Complete", Colors.BOLD + Colors.GREEN))
        lines.append(colorize("=" * 60, Colors.BOLD))
        lines.append(f"  Scan Path    : {self.result.scan_path}")
        lines.append(f"  Files Scanned: {self.result.files_scanned}")
        lines.append(f"  Duration     : {self.result.duration_seconds}s")
        lines.append("")
        lines.append(colorize("  ✅ No secrets detected!", Colors.GREEN + Colors.BOLD))
        lines.append(colorize("=" * 60, Colors.BOLD))
        lines.append("")
        return "\n".join(lines)

    def to_json(self, pretty: bool = True) -> str:
        """Generate JSON report."""
        report = {
            "tool": "SecretScan-CLI",
            "version": "1.0.0",
            "scan_time": datetime.now().isoformat(),
            "scan_path": self.result.scan_path,
            "summary": {
                "files_scanned": self.result.files_scanned,
                "files_skipped": self.result.files_skipped,
                "total_findings": self.result.total_findings,
                "critical": self.result.critical_count,
                "high": self.result.high_count,
                "medium": self.result.medium_count,
                "low": self.result.low_count,
                "duration_seconds": self.result.duration_seconds,
            },
            "findings": [f.to_dict() for f in self.result.findings],
            "errors": self.result.errors,
        }

        if pretty:
            return json.dumps(report, indent=2, ensure_ascii=False)
        return json.dumps(report, ensure_ascii=False)

    def to_html(self) -> str:
        """Generate HTML report."""
        findings_html = ""
        for f in self.result.findings:
            severity_color = {
                "critical": "#dc3545",
                "high": "#e83e8c",
                "medium": "#ffc107",
                "low": "#0dcaf0",
            }.get(f.severity, "#6c757d")

            findings_html += f"""
            <tr>
                <td><span class="severity severity-{f.severity}">{f.severity.upper()}</span></td>
                <td><code>{f.file_path}:{f.line_number}</code></td>
                <td>{f.rule_id}</td>
                <td>{f.description}</td>
                <td><code>{mask_secret(f.secret)}</code></td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecretScan-CLI Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #1a1a2e; color: #eee; padding: 40px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: #e94560; margin-bottom: 10px; font-size: 28px; }}
        .summary {{ display: flex; gap: 20px; margin: 20px 0; flex-wrap: wrap; }}
        .summary-card {{ background: #16213e; padding: 20px; border-radius: 8px; min-width: 120px; text-align: center; }}
        .summary-card .count {{ font-size: 32px; font-weight: bold; }}
        .summary-card.critical .count {{ color: #dc3545; }}
        .summary-card.high .count {{ color: #e83e8c; }}
        .summary-card.medium .count {{ color: #ffc107; }}
        .summary-card.low .count {{ color: #0dcaf0; }}
        .summary-card.total .count {{ color: #fff; }}
        .meta {{ color: #888; margin: 10px 0; font-size: 14px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th {{ background: #16213e; padding: 12px; text-align: left; font-weight: 600; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #333; }}
        tr:hover {{ background: rgba(233,69,96,0.1); }}
        code {{ background: #333; padding: 2px 6px; border-radius: 3px; font-size: 13px; }}
        .severity {{ padding: 3px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
        .severity-critical {{ background: #dc3545; color: white; }}
        .severity-high {{ background: #e83e8c; color: white; }}
        .severity-medium {{ background: #ffc107; color: #333; }}
        .severity-low {{ background: #0dcaf0; color: #333; }}
        .footer {{ margin-top: 30px; color: #666; font-size: 12px; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 SecretScan-CLI Report</h1>
        <div class="meta">
            <p>Scan Path: <code>{self.result.scan_path}</code></p>
            <p>Scan Time: {datetime.now().isoformat()}</p>
            <p>Files Scanned: {self.result.files_scanned} | Duration: {self.result.duration_seconds}s</p>
        </div>
        <div class="summary">
            <div class="summary-card critical">
                <div class="count">{self.result.critical_count}</div>
                <div>CRITICAL</div>
            </div>
            <div class="summary-card high">
                <div class="count">{self.result.high_count}</div>
                <div>HIGH</div>
            </div>
            <div class="summary-card medium">
                <div class="count">{self.result.medium_count}</div>
                <div>MEDIUM</div>
            </div>
            <div class="summary-card low">
                <div class="count">{self.result.low_count}</div>
                <div>LOW</div>
            </div>
            <div class="summary-card total">
                <div class="count">{self.result.total_findings}</div>
                <div>TOTAL</div>
            </div>
        </div>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>File:Line</th>
                    <th>Rule ID</th>
                    <th>Description</th>
                    <th>Secret</th>
                </tr>
            </thead>
            <tbody>
                {findings_html}
            </tbody>
        </table>
        <div class="footer">
            <p>Generated by SecretScan-CLI v1.0.0 - Lightweight Git Secret Leak Detection Engine</p>
        </div>
    </div>
</body>
</html>"""

    def to_markdown(self) -> str:
        """Generate Markdown report."""
        lines = []
        lines.append("# 🔍 SecretScan-CLI Report")
        lines.append("")
        lines.append(f"**Scan Path:** `{self.result.scan_path}`")
        lines.append(f"**Scan Time:** {datetime.now().isoformat()}")
        lines.append(f"**Files Scanned:** {self.result.files_scanned}")
        lines.append(f"**Duration:** {self.result.duration_seconds}s")
        lines.append("")

        lines.append("## 📊 Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        lines.append(f"| 🔴 Critical | {self.result.critical_count} |")
        lines.append(f"| 🟣 High     | {self.result.high_count} |")
        lines.append(f"| 🟡 Medium   | {self.result.medium_count} |")
        lines.append(f"| 🔵 Low      | {self.result.low_count} |")
        lines.append(f"| **Total**   | **{self.result.total_findings}** |")
        lines.append("")

        if self.result.findings:
            lines.append("## 🔎 Findings")
            lines.append("")
            lines.append("| Severity | File:Line | Rule ID | Description | Secret |")
            lines.append("|----------|-----------|---------|-------------|--------|")

            for f in self.result.findings:
                lines.append(
                    f"| {f.severity.upper()} | `{f.file_path}:{f.line_number}` | "
                    f"`{f.rule_id}` | {f.description} | `{mask_secret(f.secret)}` |"
                )
            lines.append("")

        if self.result.errors:
            lines.append("## ⚠️ Errors")
            lines.append("")
            for error in self.result.errors:
                lines.append(f"- {error}")
            lines.append("")

        lines.append("---")
        lines.append("*Generated by [SecretScan-CLI](https://github.com) v1.0.0*")
        lines.append("")

        return "\n".join(lines)

    def to_sarif(self) -> str:
        """Generate SARIF (Static Analysis Results Interchange Format) report."""
        results = []
        for f in self.result.findings:
            results.append({
                "ruleId": f.rule_id,
                "level": (
                    "error" if f.severity == "critical" else
                    "warning" if f.severity in ("high", "medium") else
                    "note"
                ),
                "message": {
                    "text": f"{f.description}: {mask_secret(f.secret)}"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file_path.replace("\\", "/")
                        },
                        "region": {
                            "startLine": f.line_number,
                            "startColumn": 1
                        }
                    }
                }]
            })

        report = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SecretScan-CLI",
                        "version": "1.0.0",
                        "informationUri": "https://github.com",
                        "rules": []
                    }
                },
                "results": results
            }]
        }

        return json.dumps(report, indent=2, ensure_ascii=False)

    def save_report(self, filepath: str, format: str = "auto") -> str:
        """Save report to a file.

        Args:
            filepath: Output file path.
            format: Report format ('json', 'html', 'markdown', 'sarif', 'auto').

        Returns:
            The file path where the report was saved.
        """
        if format == "auto":
            ext = os.path.splitext(filepath)[1].lower()
            format_map = {
                ".json": "json",
                ".html": "html",
                ".htm": "html",
                ".md": "markdown",
                ".sarif": "sarif",
            }
            format = format_map.get(ext, "json")

        content_map = {
            "json": self.to_json,
            "html": self.to_html,
            "markdown": self.to_markdown,
            "sarif": self.to_sarif,
        }

        if format not in content_map:
            raise ValueError(f"Unsupported format: {format}. Use: json, html, markdown, sarif")

        content = content_map[format]()

        # Ensure directory exists
        os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)

        return os.path.abspath(filepath)