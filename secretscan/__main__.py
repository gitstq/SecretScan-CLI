"""SecretScan-CLI - Lightweight Git Secret Leak Detection Engine.

Usage:
    python -m secretscan                          # Scan current directory
    python -m secretscan --path /path/to/repo     # Scan specific path
    python -m secretscan --git-history            # Include git history scan
    python -m secretscan --install-hook           # Install pre-commit hook
    python -m secretscan --output-format json     # Output as JSON
    python -m secretscan --output-format html -o report.html  # Save HTML report
    python -m secretscan --tui                    # Interactive TUI dashboard
    python -m secretscan --list-rules             # List all detection rules
    python -m secretscan --export-rules custom.json  # Export rules to file
"""

import sys
import os
import argparse
from pathlib import Path

from .scanner import scan_path, SecretScanner
from .reporter import Reporter
from .rules import RuleEngine
from .git_hook import GitHookManager
from .utils import Colors, colorize, get_platform_info


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="secretscan",
        description="🔍 SecretScan-CLI - Lightweight Git Secret Leak Detection Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  secretscan                                    # Scan current directory
  secretscan --path /path/to/repo               # Scan specific path
  secretscan --git-history                      # Include git history
  secretscan --output-format json -o report.json # JSON report
  secretscan --output-format html -o report.html # HTML report
  secretscan --output-format sarif -o report.sarif # SARIF report
  secretscan --install-hook                     # Install pre-commit hook
  secretscan --tui                              # Interactive TUI dashboard
  secretscan --list-rules                       # List all rules
  secretscan --rules-file custom.json           # Use custom rules
  secretscan --min-severity high                # Only high+ severity
  secretscan --no-entropy                       # Disable entropy detection
  secretscan --exclude tests/,docs/             # Exclude paths
        """,
    )

    # Scan options
    parser.add_argument("--path", "-p", default=".", help="Path to scan (default: current directory)")
    parser.add_argument("--git-history", action="store_true", help="Also scan git commit history")
    parser.add_argument("--min-severity", default="low",
                        choices=["critical", "high", "medium", "low"],
                        help="Minimum severity to report (default: low)")
    parser.add_argument("--no-entropy", action="store_true", help="Disable entropy-based detection")
    parser.add_argument("--entropy-threshold", type=float, default=4.5,
                        help="Entropy threshold for detection (default: 4.5)")
    parser.add_argument("--exclude", "-e", nargs="*", default=[],
                        help="Paths to exclude from scanning")

    # Output options
    parser.add_argument("--output-format", "-f", default="terminal",
                        choices=["terminal", "json", "html", "markdown", "sarif"],
                        help="Output format (default: terminal)")
    parser.add_argument("--output", "-o", help="Output file path")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress non-error output")

    # Rule management
    parser.add_argument("--rules-file", "-r", help="Custom rules JSON file")
    parser.add_argument("--list-rules", action="store_true", help="List all detection rules")
    parser.add_argument("--export-rules", help="Export rules to JSON file")

    # Git hooks
    parser.add_argument("--install-hook", action="store_true", help="Install pre-commit git hook")
    parser.add_argument("--uninstall-hook", action="store_true", help="Uninstall pre-commit git hook")
    parser.add_argument("--hook-status", action="store_true", help="Check git hook status")

    # TUI
    parser.add_argument("--tui", action="store_true", help="Launch interactive TUI dashboard")

    # Version
    parser.add_argument("--version", "-v", action="store_true", help="Show version")

    return parser


def print_banner():
    """Print the SecretScan-CLI banner."""
    c = Colors
    lines = [
        colorize('   ____            __             ____                  ', c.CYAN),
        colorize('  / ___| ___  ___ / _| ___ _ __  / ___|  ___ __ _ _ __  ', c.CYAN),
        colorize('  \\___ \\/ _ \\/ _ \\ |_ / _ \\ \'__| \\___ \\ / __/ _` | \'_ \\ ', c.CYAN),
        colorize('   ___) |  __/  __/  _|  __/ |     ___) | (_| (_| | | | |', c.CYAN),
        colorize('  |____/ \\___|\\___|_|  \\___|_|    |____/ \\___\\__,_|_| |_|', c.CYAN),
        colorize('                                                          ', c.CYAN),
        colorize('  Lightweight Git Secret Leak Detection Engine v1.0.0     ', c.BOLD),
        colorize('  Zero Dependencies | Cross-Platform | 80+ Rules          ', c.DIM),
    ]
    print()
    for line in lines:
        print(line)
    print()


def list_rules():
    """List all detection rules."""
    engine = RuleEngine()
    print(colorize("\n📋 Detection Rules ({})".format(engine.rule_count), Colors.BOLD))
    print(colorize("=" * 80, Colors.CYAN))

    by_category = {}
    for rule in engine.rules:
        if rule.category not in by_category:
            by_category[rule.category] = []
        by_category[rule.category].append(rule)

    severity_icons = {
        "critical": "🔴",
        "high": "🟣",
        "medium": "🟡",
        "low": "🔵",
    }

    for category, rules in sorted(by_category.items()):
        print(colorize(f"\n  [{category.upper()}] ({len(rules)} rules)", Colors.BOLD))
        for rule in rules:
            icon = severity_icons.get(rule.severity, "⚪")
            print(f"    {icon} {rule.rule_id:<30} {rule.description}")


def main():
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()

    # Version
    if args.version:
        print(f"SecretScan-CLI v1.0.0")
        print(f"Platform: {get_platform_info()}")
        return 0

    # List rules
    if args.list_rules:
        list_rules()
        return 0

    # Export rules
    if args.export_rules:
        engine = RuleEngine()
        if engine.export_rules(args.export_rules):
            print(colorize(f"✅ Rules exported to {args.export_rules}", Colors.GREEN))
        else:
            print(colorize(f"❌ Failed to export rules", Colors.RED))
            return 1
        return 0

    # Git hooks
    if args.install_hook or args.uninstall_hook:
        hook_manager = GitHookManager(args.path)
        if args.install_hook:
            success = hook_manager.install_hook("pre-commit")
        else:
            success = hook_manager.uninstall_hook("pre-commit")
        return 0 if success else 1

    if args.hook_status:
        hook_manager = GitHookManager(args.path)
        status = hook_manager.check_status()
        print(colorize("\n🔗 Git Hook Status", Colors.BOLD))
        print(f"  Git Repository: {'✅ Yes' if status['is_git_repo'] else '❌ No'}")
        print(f"  Git Root: {status['git_root']}")
        print(f"  Installed Hooks: {', '.join(status['installed_hooks']) if status['installed_hooks'] else 'None'}")
        return 0

    # Print banner
    if not args.quiet and args.output_format == "terminal" and not args.tui:
        print_banner()

    # Scan
    if not args.quiet:
        print(colorize(f"🔍 Scanning: {os.path.abspath(args.path)}", Colors.CYAN))

    result = scan_path(
        path=args.path,
        rules_file=args.rules_file,
        enable_entropy=not args.no_entropy,
        entropy_threshold=args.entropy_threshold,
        min_severity=args.min_severity,
        git_history=args.git_history,
        exclude=args.exclude,
    )

    # TUI mode
    if args.tui:
        from .tui import run_tui
        run_tui(result)
        return 0

    # Generate report
    reporter = Reporter(result)

    if args.output_format == "terminal":
        output = reporter.to_terminal()
        print(output)
    elif args.output_format == "json":
        output = reporter.to_json()
        if args.output:
            save_path = reporter.save_report(args.output, "json")
            print(colorize(f"✅ Report saved to: {save_path}", Colors.GREEN))
        else:
            print(output)
    elif args.output_format == "html":
        if args.output:
            save_path = reporter.save_report(args.output, "html")
            print(colorize(f"✅ HTML report saved to: {save_path}", Colors.GREEN))
        else:
            print(reporter.to_html())
    elif args.output_format == "markdown":
        if args.output:
            save_path = reporter.save_report(args.output, "markdown")
            print(colorize(f"✅ Markdown report saved to: {save_path}", Colors.GREEN))
        else:
            print(reporter.to_markdown())
    elif args.output_format == "sarif":
        if args.output:
            save_path = reporter.save_report(args.output, "sarif")
            print(colorize(f"✅ SARIF report saved to: {save_path}", Colors.GREEN))
        else:
            print(reporter.to_sarif())

    # Return exit code based on findings
    if result.critical_count > 0:
        return 2
    elif result.high_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())