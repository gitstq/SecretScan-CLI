"""Core scanning engine for SecretScan-CLI."""

import os
import re
import time
import subprocess
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set, Tuple
from pathlib import Path

from .rules import RuleEngine, Rule
from .entropy import find_high_entropy_strings, find_keyword_adjacent_secrets
from .utils import is_text_file, should_skip_path, safe_read_file, truncate_secret, mask_secret


@dataclass
class Finding:
    """Represents a single secret finding."""

    file_path: str
    line_number: int
    rule_id: str
    description: str
    secret: str
    severity: str
    category: str
    match_content: str
    confidence: str = "high"  # "high", "medium", "low"
    entropy: float = 0.0

    def to_dict(self) -> dict:
        return {
            "file": self.file_path,
            "line": self.line_number,
            "rule_id": self.rule_id,
            "description": self.description,
            "secret_masked": mask_secret(self.secret),
            "severity": self.severity,
            "category": self.category,
            "match": self.match_content,
            "confidence": self.confidence,
            "entropy": round(self.entropy, 2),
        }

    def __str__(self) -> str:
        return (
            f"[{self.severity.upper()}] {self.file_path}:{self.line_number} "
            f"- {self.description} ({self.rule_id})"
        )


@dataclass
class ScanResult:
    """Results of a complete scan."""

    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: List[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    scan_path: str = ""
    total_files: int = 0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "low")

    @property
    def total_findings(self) -> int:
        return len(self.findings)


class SecretScanner:
    """Main scanner that orchestrates secret detection."""

    def __init__(
        self,
        rule_engine: Optional[RuleEngine] = None,
        enable_entropy: bool = True,
        entropy_threshold: float = 4.5,
        min_severity: str = "low",
        include_paths: Optional[List[str]] = None,
        exclude_paths: Optional[List[str]] = None,
        max_file_size: int = 10 * 1024 * 1024,  # 10MB
    ):
        self.rule_engine = rule_engine or RuleEngine()
        self.enable_entropy = enable_entropy
        self.entropy_threshold = entropy_threshold
        self.min_severity = min_severity
        self.include_paths = include_paths or []
        self.exclude_paths = exclude_paths or []
        self.max_file_size = max_file_size

        # Severity ordering for filtering
        self._severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    def scan(self, path: str = ".", git_history: bool = False) -> ScanResult:
        """Scan a path for secrets.

        Args:
            path: Directory or file path to scan.
            git_history: Whether to also scan git history.

        Returns:
            ScanResult with all findings.
        """
        start_time = time.time()
        result = ScanResult(scan_path=os.path.abspath(path))

        if os.path.isfile(path):
            # Scan single file
            self._scan_file(path, result)
            result.total_files = 1
        elif os.path.isdir(path):
            # Scan directory recursively
            files = self._collect_files(path)
            result.total_files = len(files)
            for filepath in files:
                self._scan_file(filepath, result)
        else:
            result.errors.append(f"Path not found: {path}")

        # Scan git history if requested
        if git_history:
            self._scan_git_history(path, result)

        # Filter by minimum severity
        min_sev = self._severity_order.get(self.min_severity, 3)
        result.findings = [
            f for f in result.findings
            if self._severity_order.get(f.severity, 3) <= min_sev
        ]

        result.duration_seconds = round(time.time() - start_time, 2)
        return result

    def _collect_files(self, directory: str) -> List[str]:
        """Collect all scannable files from a directory."""
        files = []
        for root, dirs, filenames in os.walk(directory):
            # Filter out directories to skip
            dirs[:] = [
                d for d in dirs
                if not should_skip_path(os.path.join(root, d))
            ]

            for filename in filenames:
                filepath = os.path.join(root, filename)
                if self._should_scan_file(filepath):
                    files.append(filepath)

        return files

    def _should_scan_file(self, filepath: str) -> bool:
        """Check if a file should be scanned."""
        # Skip files that match exclude patterns
        if should_skip_path(filepath):
            return False

        # Check explicit excludes
        for exclude in self.exclude_paths:
            if exclude in filepath:
                return False

        # Check if it's a text file
        if not is_text_file(filepath):
            return False

        # Check file size
        try:
            if os.path.getsize(filepath) > self.max_file_size:
                return False
        except OSError:
            return False

        return True

    def _scan_file(self, filepath: str, result: ScanResult):
        """Scan a single file for secrets."""
        content = safe_read_file(filepath, self.max_file_size)
        if content is None:
            result.files_skipped += 1
            return

        result.files_scanned += 1

        # Rule-based detection
        self._scan_with_rules(filepath, content, result)

        # Entropy-based detection
        if self.enable_entropy:
            self._scan_with_entropy(filepath, content, result)

    def _scan_with_rules(self, filepath: str, content: str, result: ScanResult):
        """Scan content using rule patterns."""
        lines = content.split("\n")

        for rule in self.rule_engine.rules:
            if rule.compiled_pattern is None:
                continue

            # Skip rules below minimum severity
            if self._severity_order.get(rule.severity, 3) > self._severity_order.get(self.min_severity, 3):
                continue

            for match in rule.compiled_pattern.finditer(content):
                start_pos = match.start()
                # Find line number
                line_num = content[:start_pos].count("\n") + 1

                # Get the matched content
                matched = match.group(0)
                if not matched:
                    continue

                # Get the actual secret (might be different from match in some cases)
                if match.lastindex and match.lastindex >= 1:
                    secret = match.group(1)
                else:
                    secret = matched

                # Get context line
                context_line = ""
                if 0 <= line_num - 1 < len(lines):
                    context_line = lines[line_num - 1].strip()

                finding = Finding(
                    file_path=filepath,
                    line_number=line_num,
                    rule_id=rule.rule_id,
                    description=rule.description,
                    secret=secret,
                    severity=rule.severity,
                    category=rule.category,
                    match_content=context_line[:200],
                    confidence="high",
                )
                result.findings.append(finding)

    def _scan_with_entropy(self, filepath: str, content: str, result: ScanResult):
        """Scan content using entropy analysis."""
        # Only do entropy scanning if we're looking for low+ severity
        if self._severity_order.get(self.min_severity, 3) > self._severity_order.get("medium", 3):
            return

        try:
            # Import here to avoid circular imports
            from .entropy import shannon_entropy
        except ImportError:
            return

        lines = content.split("\n")

        # Find high-entropy strings
        high_entropy = find_high_entropy_strings(
            content,
            min_length=16,
            entropy_threshold=self.entropy_threshold,
        )

        for secret, pos, entropy in high_entropy:
            line_num = content[:pos].count("\n") + 1

            context_line = ""
            if 0 <= line_num - 1 < len(lines):
                context_line = lines[line_num - 1].strip()

            finding = Finding(
                file_path=filepath,
                line_number=line_num,
                rule_id="entropy-high",
                description="High entropy string (potential secret/key)",
                secret=secret,
                severity="medium",
                category="other",
                match_content=truncate_secret(context_line, 200),
                confidence="low",
                entropy=entropy,
            )
            result.findings.append(finding)

        # Find keyword-adjacent secrets
        keyword_secrets = find_keyword_adjacent_secrets(
            content,
            entropy_threshold=max(self.entropy_threshold - 0.5, 3.5),
        )

        for keyword, secret, pos, entropy in keyword_secrets:
            line_num = content[:pos].count("\n") + 1

            context_line = ""
            if 0 <= line_num - 1 < len(lines):
                context_line = lines[line_num - 1].strip()

            finding = Finding(
                file_path=filepath,
                line_number=line_num,
                rule_id="entropy-keyword",
                description=f"Potential secret near keyword '{keyword}'",
                secret=secret,
                severity="medium",
                category="other",
                match_content=truncate_secret(context_line, 200),
                confidence="medium",
                entropy=entropy,
            )
            result.findings.append(finding)

    def _scan_git_history(self, path: str, result: ScanResult):
        """Scan git history for secrets using git log."""
        git_root = path
        if os.path.isfile(path):
            git_root = os.path.dirname(path)

        try:
            # Get list of all commits
            proc = subprocess.run(
                ["git", "log", "--all", "--pretty=format:%H", "--", "."],
                cwd=git_root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                result.errors.append(f"Git history scan failed: {proc.stderr.strip()}")
                return

            commits = [c for c in proc.stdout.strip().split("\n") if c]

            # Limit history scan to recent 100 commits for performance
            for commit in commits[:100]:
                # Get diff for this commit
                diff_proc = subprocess.run(
                    ["git", "show", "--format=", "--no-color", commit],
                    cwd=git_root,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if diff_proc.returncode != 0:
                    continue

                diff_content = diff_proc.stdout

                # Scan diff lines that start with '+' (added lines)
                for line in diff_content.split("\n"):
                    if line.startswith("+") and not line.startswith("+++"):
                        # Use rule engine on this line
                        for rule in self.rule_engine.rules:
                            if rule.compiled_pattern and rule.compiled_pattern.search(line):
                                finding = Finding(
                                    file_path=f"git:commit:{commit[:8]}",
                                    line_number=0,
                                    rule_id=rule.rule_id,
                                    description=f"[Git History] {rule.description}",
                                    secret=truncate_secret(line[1:], 40),
                                    severity=rule.severity,
                                    category=rule.category,
                                    match_content=line[1:200],
                                    confidence="medium",
                                )
                                result.findings.append(finding)
                                break

        except (subprocess.TimeoutExpired, subprocess.SubprocessError, FileNotFoundError):
            result.errors.append("Git history scan failed: git command not available or timed out")
        except Exception as e:
            result.errors.append(f"Git history scan error: {str(e)}")


def scan_path(
    path: str = ".",
    rules_file: Optional[str] = None,
    enable_entropy: bool = True,
    entropy_threshold: float = 4.5,
    min_severity: str = "low",
    git_history: bool = False,
    exclude: Optional[List[str]] = None,
) -> ScanResult:
    """Convenience function to scan a path.

    Args:
        path: Path to scan.
        rules_file: Optional JSON file with custom rules.
        enable_entropy: Enable entropy-based detection.
        entropy_threshold: Entropy threshold for detection.
        min_severity: Minimum severity to report (critical/high/medium/low).
        git_history: Also scan git history.
        exclude: List of paths to exclude.

    Returns:
        ScanResult with findings.
    """
    engine = RuleEngine()

    if rules_file:
        loaded = engine.load_custom_rules_from_file(rules_file)
        if loaded == 0:
            print(f"Warning: No rules loaded from {rules_file}")

    scanner = SecretScanner(
        rule_engine=engine,
        enable_entropy=enable_entropy,
        entropy_threshold=entropy_threshold,
        min_severity=min_severity,
        exclude_paths=exclude or [],
    )

    return scanner.scan(path, git_history=git_history)