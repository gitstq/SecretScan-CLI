"""Terminal User Interface (TUI) dashboard for SecretScan-CLI."""

import os
import sys
import time
from datetime import datetime
from typing import List, Optional, Dict

from .scanner import ScanResult, Finding
from .utils import Colors, colorize, mask_secret


class TUIDashboard:
    """Interactive terminal dashboard for viewing scan results."""

    def __init__(self, result: ScanResult):
        self.result = result
        self.selected_index = 0
        self.filter_severity: Optional[str] = None
        self.filter_category: Optional[str] = None
        self.search_term: str = ""
        self.view_mode = "list"  # "list", "detail", "summary"

    def run(self):
        """Run the interactive TUI dashboard."""
        try:
            self._main_loop()
        except KeyboardInterrupt:
            self._cleanup()

    def _main_loop(self):
        """Main interactive loop."""
        while True:
            self._clear_screen()
            self._render()
            key = self._get_key()

            if key == "q" or key == "Q":
                break
            elif key == "up" or key == "k":
                self.selected_index = max(0, self.selected_index - 1)
            elif key == "down" or key == "j":
                self.selected_index = min(
                    len(self._filtered_findings) - 1,
                    self.selected_index + 1
                )
            elif key == "1":
                self.filter_severity = "critical" if self.filter_severity != "critical" else None
                self.selected_index = 0
            elif key == "2":
                self.filter_severity = "high" if self.filter_severity != "high" else None
                self.selected_index = 0
            elif key == "3":
                self.filter_severity = "medium" if self.filter_severity != "medium" else None
                self.selected_index = 0
            elif key == "4":
                self.filter_severity = "low" if self.filter_severity != "low" else None
                self.selected_index = 0
            elif key == "s":
                self.view_mode = "summary" if self.view_mode != "summary" else "list"
            elif key == "d":
                if self.view_mode == "detail":
                    self.view_mode = "list"
                elif self._filtered_findings:
                    self.view_mode = "detail"
            elif key == "r":
                self.filter_severity = None
                self.filter_category = None
                self.search_term = ""
                self.selected_index = 0

    def _clear_screen(self):
        """Clear the terminal screen."""
        os.system("cls" if os.name == "nt" else "clear")

    def _get_key(self) -> str:
        """Get a single keypress from the user."""
        if os.name == "nt":
            import msvcrt
            key = msvcrt.getch()
            if key == b"\xe0":
                key = msvcrt.getch()
                if key == b"H":
                    return "up"
                elif key == b"P":
                    return "down"
            return key.decode("utf-8", errors="replace")
        else:
            import termios
            import tty
            fd = sys.stdin.fileno()
            old_settings = termios.tcgetattr(fd)
            try:
                tty.setraw(fd)
                ch = sys.stdin.read(1)
                if ch == "\x1b":
                    ch2 = sys.stdin.read(1)
                    if ch2 == "[":
                        ch3 = sys.stdin.read(1)
                        if ch3 == "A":
                            return "up"
                        elif ch3 == "B":
                            return "down"
                        return ch3
                    return ch2
                return ch
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    @property
    def _filtered_findings(self) -> List[Finding]:
        """Get findings filtered by current filters."""
        findings = self.result.findings
        if self.filter_severity:
            findings = [f for f in findings if f.severity == self.filter_severity]
        if self.filter_category:
            findings = [f for f in findings if f.category == self.filter_category]
        if self.search_term:
            term = self.search_term.lower()
            findings = [
                f for f in findings
                if term in f.description.lower()
                or term in f.file_path.lower()
                or term in f.rule_id.lower()
            ]
        return findings

    def _render(self):
        """Render the dashboard."""
        width = os.get_terminal_size().columns
        height = os.get_terminal_size().lines

        # Header
        self._print_header(width)

        if self.view_mode == "summary":
            self._render_summary(width, height)
        elif self.view_mode == "detail" and self._filtered_findings:
            self._render_detail(width, height)
        else:
            self._render_list(width, height)

        # Footer
        self._print_footer(width)

    def _print_header(self, width: int):
        """Print the dashboard header."""
        print(colorize("╔" + "═" * (width - 2) + "╗", Colors.CYAN))
        title = " SecretScan-CLI - Interactive Dashboard "
        padded = title.center(width - 2)
        print(colorize("║" + padded + "║", Colors.CYAN + Colors.BOLD))
        print(colorize("╠" + "═" * (width - 2) + "╣", Colors.CYAN))

        # Scan info
        info = f" Path: {self.result.scan_path} | Files: {self.result.files_scanned} | Findings: {self.result.total_findings} | Time: {self.result.duration_seconds}s "
        print(colorize("║" + info[:width - 2].ljust(width - 2) + "║", Colors.DIM))

        # Active filters
        filters = []
        if self.filter_severity:
            severity_color = {
                "critical": Colors.RED, "high": Colors.MAGENTA,
                "medium": Colors.YELLOW, "low": Colors.BLUE,
            }.get(self.filter_severity, Colors.WHITE)
            filters.append(colorize(f"Severity={self.filter_severity.upper()}", severity_color))
        if self.filter_category:
            filters.append(f"Category={self.filter_category}")
        if self.search_term:
            filters.append(f"Search='{self.search_term}'")

        if filters:
            filter_str = " | ".join(filters)
            print(colorize("║ Filters: " + filter_str[:width - 12].ljust(width - 12) + "║", Colors.YELLOW))

        print(colorize("╠" + "═" * (width - 2) + "╣", Colors.CYAN))

    def _render_summary(self, width: int, height: int):
        """Render the summary view."""
        # Severity distribution
        total = max(self.result.total_findings, 1)
        crit_pct = self.result.critical_count / total * 100
        high_pct = self.result.high_count / total * 100
        med_pct = self.result.medium_count / total * 100
        low_pct = self.result.low_count / total * 100

        # Draw bar chart
        bar_width = width - 20
        print(colorize(f"║ {'🔴 CRITICAL':<12} ", Colors.RED), end="")
        crit_bar = int(bar_width * crit_pct / 100)
        print(colorize("█" * crit_bar + " " * (bar_width - crit_bar), Colors.RED), end="")
        print(colorize(f" {self.result.critical_count:>4} ║", Colors.RED))

        print(colorize(f"║ {'🟣 HIGH':<12} ", Colors.MAGENTA), end="")
        high_bar = int(bar_width * high_pct / 100)
        print(colorize("█" * high_bar + " " * (bar_width - high_bar), Colors.MAGENTA), end="")
        print(colorize(f" {self.result.high_count:>4} ║", Colors.MAGENTA))

        print(colorize(f"║ {'🟡 MEDIUM':<12} ", Colors.YELLOW), end="")
        med_bar = int(bar_width * med_pct / 100)
        print(colorize("█" * med_bar + " " * (bar_width - med_bar), Colors.YELLOW), end="")
        print(colorize(f" {self.result.medium_count:>4} ║", Colors.YELLOW))

        print(colorize(f"║ {'🔵 LOW':<12} ", Colors.BLUE), end="")
        low_bar = int(bar_width * low_pct / 100)
        print(colorize("█" * low_bar + " " * (bar_width - low_bar), Colors.BLUE), end="")
        print(colorize(f" {self.result.low_count:>4} ║", Colors.BLUE))

        print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))

        # Category breakdown
        categories: Dict[str, int] = {}
        for f in self.result.findings:
            categories[f.category] = categories.get(f.category, 0) + 1

        print(colorize(f"║ {'Category Breakdown':^{width - 2}} ║", Colors.BOLD))
        for cat, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
            line = f"   {cat}: {count}"
            print(colorize("║" + line[:width - 2].ljust(width - 2) + "║", Colors.DIM))

        # Fill remaining space
        for _ in range(max(0, height - 16 - len(categories))):
            print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))

    def _render_list(self, width: int, height: int):
        """Render the findings list view."""
        findings = self._filtered_findings

        if not findings:
            print(colorize(f"║ {'✅ No findings match current filters':^{width - 2}} ║", Colors.GREEN))
            for _ in range(max(0, height - 12)):
                print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))
            return

        # Column headers
        cols = f" {'#':<4} {'Severity':<10} {'File:Line':<{width - 50}} {'Rule':<20} {'Description':<20}"
        print(colorize("║" + cols[:width - 2].ljust(width - 2) + "║", Colors.BOLD + Colors.CYAN))
        print(colorize("╟" + "─" * (width - 2) + "╢", Colors.CYAN))

        # Calculate visible range
        list_height = height - 16
        start_idx = max(0, self.selected_index - list_height // 2)
        end_idx = min(len(findings), start_idx + list_height)

        severity_colors = {
            "critical": Colors.RED,
            "high": Colors.MAGENTA,
            "medium": Colors.YELLOW,
            "low": Colors.BLUE,
        }

        for i in range(start_idx, end_idx):
            f = findings[i]
            prefix = " > " if i == self.selected_index else "   "
            sv_color = severity_colors.get(f.severity, Colors.WHITE)

            severity_str = f.severity.upper()
            file_line = f"{f.file_path}:{f.line_number}"
            if len(file_line) > width - 50:
                file_line = "..." + file_line[-(width - 53):]

            line = (
                f"{prefix}{i:<3} "
                f"{colorize(severity_str, sv_color):<18} "
                f"{file_line:<{width - 50}} "
                f"{f.rule_id:<20}"
            )
            print(colorize("║" + line[:width - 2].ljust(width - 2) + "║", Colors.WHITE if i == self.selected_index else Colors.DIM))

        # Fill remaining
        for _ in range(max(0, list_height - (end_idx - start_idx))):
            print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))

    def _render_detail(self, width: int, height: int):
        """Render the detail view for a single finding."""
        findings = self._filtered_findings
        if not findings or self.selected_index >= len(findings):
            return

        f = findings[self.selected_index]
        severity_color = {
            "critical": Colors.RED, "high": Colors.MAGENTA,
            "medium": Colors.YELLOW, "low": Colors.BLUE,
        }.get(f.severity, Colors.WHITE)

        print(colorize(f"║ {'Finding Detail':^{width - 2}} ║", Colors.BOLD))
        print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))
        print(colorize(f"║   Severity  : {colorize(f.severity.upper(), severity_color)}{' ' * (width - 18 - len(f.severity))}║", Colors.CYAN))
        print(colorize(f"║   Rule ID   : {f.rule_id}{' ' * (width - 17 - len(f.rule_id))}║", Colors.CYAN))
        print(colorize(f"║   Category  : {f.category}{' ' * (width - 17 - len(f.category))}║", Colors.CYAN))
        print(colorize(f"║   File      : {f.file_path}{' ' * (width - 17 - len(f.file_path))}║", Colors.CYAN))
        print(colorize(f"║   Line      : {f.line_number}{' ' * (width - 17 - len(str(f.line_number)))}║", Colors.CYAN))
        print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))
        print(colorize(f"║   Description: {f.description}{' ' * (width - 19 - len(f.description))}║", Colors.CYAN))
        print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))
        print(colorize(f"║   Secret    : {mask_secret(f.secret)}{' ' * (width - 19 - len(mask_secret(f.secret)))}║", Colors.CYAN))
        if f.entropy > 0:
            print(colorize(f"║   Entropy   : {f.entropy:.2f}{' ' * (width - 19)}║", Colors.CYAN))
        print(colorize(f"║   Confidence: {f.confidence}{' ' * (width - 19 - len(f.confidence))}║", Colors.CYAN))
        print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))

        if f.match_content:
            print(colorize(f"║   Context   :", Colors.CYAN))
            # Wrap context to fit
            ctx = f.match_content
            while ctx:
                chunk = ctx[:width - 18]
                ctx = ctx[width - 18:]
                print(colorize(f"║     {chunk}{' ' * (width - 8 - len(chunk))}║", Colors.DIM))

        # Fill remaining
        for _ in range(max(0, height - 22)):
            print(colorize("║" + " " * (width - 2) + "║", Colors.CYAN))

    def _print_footer(self, width: int):
        """Print the dashboard footer."""
        print(colorize("╠" + "═" * (width - 2) + "╣", Colors.CYAN))
        shortcuts = (
            " [1-4] Filter Severity  [↑↓/jk] Navigate  [s] Summary  [d] Detail  "
            "[r] Reset  [q] Quit "
        )
        print(colorize("║" + shortcuts[:width - 2].ljust(width - 2) + "║", Colors.CYAN))
        print(colorize("╚" + "═" * (width - 2) + "╝", Colors.CYAN))

    def _cleanup(self):
        """Cleanup on exit."""
        self._clear_screen()
        print(colorize("👋 SecretScan-CLI Dashboard closed.", Colors.GREEN))


def run_tui(result: ScanResult):
    """Run the TUI dashboard with a scan result."""
    dashboard = TUIDashboard(result)
    dashboard.run()


def run_tui_standalone(scan_path: str = "."):
    """Run a scan and then launch the TUI dashboard."""
    from .scanner import scan_path as do_scan

    print(colorize("🔍 Scanning...", Colors.CYAN))
    result = do_scan(path=scan_path)
    print(colorize(f"✅ Scan complete. {result.total_findings} findings.", Colors.GREEN))
    run_tui(result)