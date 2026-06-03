"""Tests for SecretScan-CLI."""

import os
import sys
import json
import tempfile
import unittest
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secretscan.rules import RuleEngine, Rule, BUILTIN_RULES
from secretscan.entropy import shannon_entropy, find_high_entropy_strings, is_likely_secret
from secretscan.scanner import SecretScanner, scan_path, Finding, ScanResult
from secretscan.utils import (
    is_text_file, should_skip_path, is_binary_content,
    safe_read_file, mask_secret, truncate_secret, sha256_hash,
)


class TestUtils(unittest.TestCase):
    """Test utility functions."""

    def test_is_text_file(self):
        self.assertTrue(is_text_file("test.py"))
        self.assertTrue(is_text_file("test.js"))
        self.assertTrue(is_text_file("test.yaml"))
        self.assertTrue(is_text_file("test.json"))
        self.assertTrue(is_text_file(".env"))
        self.assertTrue(is_text_file(".env.production"))
        self.assertFalse(is_text_file("test.png"))
        self.assertFalse(is_text_file("test.pdf"))
        self.assertFalse(is_text_file("test.zip"))

    def test_should_skip_path(self):
        self.assertTrue(should_skip_path("node_modules/package/index.js"))
        self.assertTrue(should_skip_path(".git/config"))
        self.assertTrue(should_skip_path("dist/bundle.js"))
        self.assertTrue(should_skip_path("test.min.js"))
        self.assertFalse(should_skip_path("src/main.py"))
        self.assertFalse(should_skip_path("README.md"))

    def test_is_binary_content(self):
        self.assertTrue(is_binary_content(b"\x00\x01\x02\x03"))
        self.assertFalse(is_binary_content(b"Hello, World!"))
        self.assertFalse(is_binary_content(b"print('hello')"))

    def test_mask_secret(self):
        self.assertEqual(mask_secret("abcd1234efgh5678"), "abcd********5678")
        self.assertEqual(mask_secret("short"), "*****")
        self.assertEqual(mask_secret("ab"), "**")

    def test_truncate_secret(self):
        self.assertEqual(truncate_secret("short", 10), "short")
        long_str = "a" * 50
        self.assertIn("...", truncate_secret(long_str, 40))

    def test_sha256_hash(self):
        self.assertEqual(
            sha256_hash("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )


class TestEntropy(unittest.TestCase):
    """Test entropy-based detection."""

    def test_shannon_entropy_low(self):
        """Low entropy for repetitive strings."""
        self.assertLess(shannon_entropy("aaaa"), 1.0)
        self.assertLess(shannon_entropy("abcabc"), 2.0)

    def test_shannon_entropy_high(self):
        """High entropy for random strings."""
        self.assertGreater(shannon_entropy("Kx9mP2vL7qR4nW8"), 3.5)
        self.assertGreater(shannon_entropy("abcdefghijklmnopqrstuvwxyz0123456789"), 4.0)

    def test_find_high_entropy_strings(self):
        content = 'api_key = "Kx9mP2vL7qR4nW8tY3fA6sD1"'
        results = find_high_entropy_strings(content, min_length=10, entropy_threshold=3.5)
        self.assertGreater(len(results), 0)

    def test_is_likely_secret(self):
        self.assertTrue(is_likely_secret("Kx9mP2vL7qR4nW8tY3fA"))
        self.assertFalse(is_likely_secret("hello"))
        self.assertFalse(is_likely_secret("12345678"))


class TestRules(unittest.TestCase):
    """Test rule engine and built-in rules."""

    def test_rule_compilation(self):
        """All built-in rules should compile."""
        for rule in BUILTIN_RULES:
            self.assertIsNotNone(
                rule.compiled_pattern,
                f"Rule {rule.rule_id} failed to compile"
            )

    def test_github_token_detection(self):
        engine = RuleEngine()
        content = 'GITHUB_TOKEN = "ghp_abc123def456ghi789jkl012mno345pqr678stu"'
        for rule in engine.rules:
            if rule.rule_id == "github-token":
                match = rule.compiled_pattern.search(content)
                self.assertIsNotNone(match, "GitHub token should be detected")
                break

    def test_aws_key_detection(self):
        engine = RuleEngine()
        content = 'AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE'
        for rule in engine.rules:
            if rule.rule_id == "aws-access-key":
                match = rule.compiled_pattern.search(content)
                self.assertIsNotNone(match, "AWS key should be detected")
                break

    def test_private_key_detection(self):
        engine = RuleEngine()
        content = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
-----END RSA PRIVATE KEY-----"""
        for rule in engine.rules:
            if rule.rule_id == "rsa-private-key":
                match = rule.compiled_pattern.search(content)
                self.assertIsNotNone(match, "RSA private key should be detected")
                break

    def test_jwt_detection(self):
        engine = RuleEngine()
        content = 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
        for rule in engine.rules:
            if rule.rule_id == "jwt-token":
                match = rule.compiled_pattern.search(content)
                self.assertIsNotNone(match, "JWT token should be detected")
                break

    def test_custom_rules_load(self):
        engine = RuleEngine()
        # Create temp custom rules file
        custom_rules = [
            {
                "rule_id": "custom-test",
                "description": "Custom test rule",
                "pattern": "CUSTOM_SECRET_[A-Z0-9]{10}",
                "severity": "high",
                "category": "api_key",
                "tags": ["custom"]
            }
        ]
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(custom_rules, f)
            temp_path = f.name

        try:
            count = engine.load_custom_rules_from_file(temp_path)
            self.assertEqual(count, 1)
            self.assertEqual(engine.rule_count, len(BUILTIN_RULES) + 1)
        finally:
            os.unlink(temp_path)

    def test_export_rules(self):
        engine = RuleEngine()
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            temp_path = f.name

        try:
            self.assertTrue(engine.export_rules(temp_path))
            with open(temp_path, "r") as f:
                data = json.load(f)
            self.assertGreater(len(data), 0)
        finally:
            os.unlink(temp_path)


class TestScanner(unittest.TestCase):
    """Test the scanning engine."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _create_file(self, filename: str, content: str) -> str:
        filepath = os.path.join(self.temp_dir, filename)
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w") as f:
            f.write(content)
        return filepath

    def test_scan_detects_github_token(self):
        self._create_file("config.py", 'GITHUB_TOKEN = "ghp_abc123def456ghi789jkl012mno345pqr678stu"')
        result = scan_path(self.temp_dir, enable_entropy=False)
        self.assertGreaterEqual(result.total_findings, 1)
        self.assertTrue(any(f.rule_id == "github-token" for f in result.findings))

    def test_scan_detects_aws_key(self):
        self._create_file("aws_config.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
        result = scan_path(self.temp_dir, enable_entropy=False)
        self.assertTrue(any(f.rule_id == "aws-access-key" for f in result.findings))

    def test_scan_detects_private_key(self):
        self._create_file("key.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcUx3tqNpFq7GZ4XkLmBwDfHjKsTyVuWeRzQp\n-----END RSA PRIVATE KEY-----")
        result = scan_path(self.temp_dir, enable_entropy=False)
        self.assertTrue(any(f.rule_id == "rsa-private-key" for f in result.findings))

    def test_scan_detects_password_in_url(self):
        self._create_file("db_config.py", 'DATABASE_URL = "mysql://admin:mysecretpassword@localhost:3306/db"')
        result = scan_path(self.temp_dir, enable_entropy=False)
        self.assertTrue(any(f.rule_id == "password-in-url" for f in result.findings))

    def test_scan_skips_binary_files(self):
        self._create_file("image.png", "\x00\x01\x02\x03")
        result = scan_path(self.temp_dir)
        self.assertEqual(result.files_scanned, 0)

    def test_scan_exclude_paths(self):
        self._create_file("tests/secret.py", 'API_KEY = "sk-abc123def456ghi789jkl012mno345pqr678stu"')
        result = scan_path(self.temp_dir, exclude=["tests/"])
        self.assertEqual(result.total_findings, 0)

    def test_min_severity_filter(self):
        self._create_file("config.py", 'GITHUB_TOKEN = "ghp_abc123def456ghi789jkl012mno345pqr678stu"')
        result = scan_path(self.temp_dir, min_severity="high", enable_entropy=False)
        # GitHub token is critical, so it should still be found
        self.assertGreaterEqual(result.total_findings, 1)

    def test_scan_empty_directory(self):
        result = scan_path(self.temp_dir)
        self.assertEqual(result.total_findings, 0)
        self.assertEqual(result.files_scanned, 0)

    def test_finding_to_dict(self):
        finding = Finding(
            file_path="test.py",
            line_number=10,
            rule_id="github-token",
            description="GitHub Token",
            secret="ghp_secret",
            severity="critical",
            category="api_key",
            match_content="GITHUB_TOKEN = ghp_secret",
        )
        d = finding.to_dict()
        self.assertEqual(d["file"], "test.py")
        self.assertEqual(d["line"], 10)
        self.assertEqual(d["severity"], "critical")
        self.assertNotEqual(d["secret_masked"], "ghp_secret")

    def test_scan_result_statistics(self):
        result = ScanResult()
        result.findings = [
            Finding("a.py", 1, "r1", "desc", "sec1", "critical", "api_key", ""),
            Finding("b.py", 2, "r2", "desc", "sec2", "critical", "api_key", ""),
            Finding("c.py", 3, "r3", "desc", "sec3", "high", "api_key", ""),
            Finding("d.py", 4, "r4", "desc", "sec4", "medium", "api_key", ""),
            Finding("e.py", 5, "r5", "desc", "sec5", "low", "api_key", ""),
        ]
        self.assertEqual(result.critical_count, 2)
        self.assertEqual(result.high_count, 1)
        self.assertEqual(result.medium_count, 1)
        self.assertEqual(result.low_count, 1)
        self.assertEqual(result.total_findings, 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)