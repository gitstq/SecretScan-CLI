"""Git hook management for SecretScan-CLI."""

import os
import sys
import stat
import shutil
from pathlib import Path
from typing import Optional, List

from .utils import find_git_root, colorize, Colors


PRE_COMMIT_HOOK_TEMPLATE = """#!/bin/sh
# SecretScan-CLI Pre-Commit Hook
# Automatically scan staged files for secrets before committing.
# Installed by SecretScan-CLI v{version}

echo "🔍 SecretScan-CLI: Scanning staged files for secrets..."

# Get list of staged files
STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM)

if [ -z "$STAGED_FILES" ]; then
    echo "✅ No staged files to scan."
    exit 0
fi

# Run SecretScan-CLI on staged files
python3 -m secretscan --path . --no-git-history --min-severity high --output-format terminal

SCAN_EXIT=$?

if [ $SCAN_EXIT -ne 0 ]; then
    echo ""
    echo "⚠️  SecretScan-CLI detected potential secrets in your commit!"
    echo "   Please review the findings above and remove any secrets before committing."
    echo "   To bypass this check (NOT RECOMMENDED): git commit --no-verify"
    exit 1
fi

echo "✅ No secrets detected in staged files."
exit 0
"""

COMMIT_MSG_HOOK_TEMPLATE = """#!/bin/sh
# SecretScan-CLI Commit Message Hook
# Scan commit messages for potential secrets.
# Installed by SecretScan-CLI v{version}

COMMIT_MSG_FILE="$1"

# Check if commit message contains potential secrets
if grep -qE '(AKIA|ghp_|gho_|ghu_|ghs_|ghr_|sk-(proj-)?[A-Za-z0-9]{{32,}}|xoxb-|AIza[0-9A-Za-z\\-_]{{35}})' "$COMMIT_MSG_FILE"; then
    echo "⚠️  SecretScan-CLI: Potential secret detected in commit message!"
    echo "   Please remove any secrets from your commit message."
    exit 1
fi

exit 0
"""


class GitHookManager:
    """Manages git hooks for SecretScan-CLI integration."""

    def __init__(self, repo_path: str = "."):
        self.repo_path = repo_path
        self.version = "1.0.0"

    def find_git_dir(self) -> Optional[str]:
        """Find the .git directory for the repository."""
        git_root = find_git_root(self.repo_path)
        if git_root:
            return os.path.join(git_root, ".git")
        return None

    def install_hook(self, hook_name: str = "pre-commit") -> bool:
        """Install a git hook.

        Args:
            hook_name: Name of the hook to install (pre-commit, commit-msg, etc.)

        Returns:
            True if installation succeeded.
        """
        git_dir = self.find_git_dir()
        if not git_dir:
            print(colorize("❌ Not a git repository. Run 'git init' first.", Colors.RED))
            return False

        hooks_dir = os.path.join(git_dir, "hooks")
        os.makedirs(hooks_dir, exist_ok=True)

        hook_path = os.path.join(hooks_dir, hook_name)

        # Check if hook already exists
        if os.path.exists(hook_path):
            # Backup existing hook
            backup_path = hook_path + ".backup"
            print(colorize(f"⚠️  Existing {hook_name} hook found. Backing up to {backup_path}", Colors.YELLOW))
            try:
                shutil.copy2(hook_path, backup_path)
            except (IOError, OSError) as e:
                print(colorize(f"❌ Failed to backup existing hook: {e}", Colors.RED))
                return False

        # Write hook content
        if hook_name == "pre-commit":
            content = PRE_COMMIT_HOOK_TEMPLATE.format(version=self.version)
        elif hook_name == "commit-msg":
            content = COMMIT_MSG_HOOK_TEMPLATE.format(version=self.version)
        else:
            print(colorize(f"❌ Unsupported hook: {hook_name}", Colors.RED))
            return False

        try:
            with open(hook_path, "w") as f:
                f.write(content)

            # Make executable
            os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            print(colorize(f"✅ Git {hook_name} hook installed successfully!", Colors.GREEN))
            print(colorize(f"   Hook path: {hook_path}", Colors.DIM))
            return True

        except (IOError, OSError) as e:
            print(colorize(f"❌ Failed to install hook: {e}", Colors.RED))
            return False

    def uninstall_hook(self, hook_name: str = "pre-commit") -> bool:
        """Uninstall a git hook.

        Args:
            hook_name: Name of the hook to uninstall.

        Returns:
            True if uninstallation succeeded.
        """
        git_dir = self.find_git_dir()
        if not git_dir:
            print(colorize("❌ Not a git repository.", Colors.RED))
            return False

        hook_path = os.path.join(git_dir, "hooks", hook_name)

        if not os.path.exists(hook_path):
            print(colorize(f"ℹ️  {hook_name} hook not found.", Colors.YELLOW))
            return True

        try:
            os.remove(hook_path)
            print(colorize(f"✅ Git {hook_name} hook uninstalled.", Colors.GREEN))
            return True
        except (IOError, OSError) as e:
            print(colorize(f"❌ Failed to uninstall hook: {e}", Colors.RED))
            return False

    def list_hooks(self) -> List[str]:
        """List installed SecretScan-CLI hooks."""
        git_dir = self.find_git_dir()
        if not git_dir:
            return []

        hooks_dir = os.path.join(git_dir, "hooks")
        if not os.path.isdir(hooks_dir):
            return []

        installed = []
        for hook_name in ["pre-commit", "commit-msg", "pre-push"]:
            hook_path = os.path.join(hooks_dir, hook_name)
            if os.path.exists(hook_path):
                try:
                    with open(hook_path, "r") as f:
                        content = f.read()
                    if "SecretScan-CLI" in content:
                        installed.append(hook_name)
                except (IOError, OSError):
                    pass

        return installed

    def check_status(self) -> dict:
        """Check the status of git hooks.

        Returns:
            Dict with hook status information.
        """
        git_dir = self.find_git_dir()
        git_root = find_git_root(self.repo_path)

        status = {
            "is_git_repo": git_dir is not None,
            "git_root": git_root or "N/A",
            "installed_hooks": self.list_hooks() if git_dir else [],
        }

        return status