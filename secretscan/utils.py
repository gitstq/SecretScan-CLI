"""Utility functions for SecretScan-CLI."""

import os
import re
import sys
import hashlib
import platform
from pathlib import Path
from typing import List, Set, Optional, Tuple


# ANSI color codes for terminal output
class Colors:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# Common file extensions to scan
TEXT_EXTENSIONS: Set[str] = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".rb",
    ".php", ".c", ".cpp", ".h", ".hpp", ".cs", ".swift", ".kt", ".scala",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".yaml", ".yml", ".json", ".xml", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".properties", ".gradle", ".maven",
    ".md", ".txt", ".rst", ".tex", ".log",
    ".html", ".css", ".scss", ".sass", ".less", ".vue", ".svelte",
    ".sql", ".graphql", ".proto",
    ".dockerfile", ".makefile", ".cmake", ".gitignore",
    ".tf", ".hcl", ".bicep", ".arm",
    ".pem", ".key", ".pub", ".crt", ".cer",
}

# Files to always skip
SKIP_FILES: Set[str] = {
    ".git", ".svn", ".hg", ".DS_Store", "Thumbs.db",
    "node_modules", "__pycache__", ".venv", "venv", ".tox",
    ".eggs", "*.egg-info", "build", "dist", "target",
    ".idea", ".vscode", ".vs", "*.sublime-*",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "Gemfile.lock",
    "Cargo.lock", "composer.lock", "go.sum",
    "*.min.js", "*.min.css", "*.map",
    "*.pyc", "*.pyo", "*.class", "*.o", "*.so", "*.dylib", "*.dll",
    "*.pdf", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.svg",
    "*.woff", "*.woff2", "*.ttf", "*.eot", "*.mp3", "*.mp4", "*.zip",
    "*.tar", "*.gz", "*.bz2", "*.7z", "*.rar",
}


def is_text_file(filepath: str) -> bool:
    """Check if a file is likely a text file based on extension."""
    ext = os.path.splitext(filepath)[1].lower()
    filename = os.path.basename(filepath).lower()

    # Check by extension
    if ext in TEXT_EXTENSIONS:
        return True

    # Check common filenames without extensions
    no_ext_files = {"dockerfile", "makefile", "jenkinsfile", "vagrantfile",
                    "gemfile", "rakefile", "procfile", "license", "authors",
                    "contributing", "changelog", "readme"}
    if filename in no_ext_files:
        return True

    # Check .env files
    if filename.startswith(".env"):
        return True

    return False


def should_skip_path(path: str) -> bool:
    """Check if a path should be skipped during scanning."""
    parts = Path(path).parts
    for part in parts:
        for skip in SKIP_FILES:
            if skip.startswith("*."):
                if part.endswith(skip[1:]):
                    return True
            elif part == skip:
                return True
    return False


def is_binary_content(content: bytes) -> bool:
    """Check if content appears to be binary."""
    if not content:
        return False
    # Check for null bytes
    if b"\x00" in content[:8192]:
        return True
    # Check ratio of printable characters
    text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x7F)) | set(range(0x80, 0x100)))
    non_text = content[:8192].translate(None, text_chars)
    return len(non_text) / max(len(content[:8192]), 1) > 0.30


def get_platform_info() -> str:
    """Get platform information string."""
    return f"{platform.system()}/{platform.release()} ({platform.machine()})"


def sha256_hash(data: str) -> str:
    """Compute SHA256 hash of a string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def find_git_root(path: str = ".") -> Optional[str]:
    """Find the root directory of a git repository."""
    current = os.path.abspath(path)
    while current != os.path.dirname(current):
        if os.path.isdir(os.path.join(current, ".git")):
            return current
        current = os.path.dirname(current)
    return None


def safe_read_file(filepath: str, max_size: int = 10 * 1024 * 1024) -> Optional[str]:
    """Safely read a file with size limit and encoding detection."""
    try:
        file_size = os.path.getsize(filepath)
        if file_size > max_size:
            return None
        if file_size == 0:
            return None

        with open(filepath, "rb") as f:
            raw = f.read()

        if is_binary_content(raw):
            return None

        # Try UTF-8 first, then fallback encodings
        for encoding in ["utf-8", "latin-1", "cp1252", "iso-8859-1"]:
            try:
                return raw.decode(encoding)
            except (UnicodeDecodeError, LookupError):
                continue

        # Last resort: decode with errors='replace'
        return raw.decode("utf-8", errors="replace")

    except (IOError, OSError, PermissionError):
        return None


def colorize(text: str, color: str) -> str:
    """Apply ANSI color to text."""
    if not sys.stdout.isatty():
        return text
    return f"{color}{text}{Colors.RESET}"


def truncate_secret(secret: str, max_len: int = 40) -> str:
    """Truncate a secret for safe display."""
    if len(secret) <= max_len:
        return secret
    half = (max_len - 5) // 2
    return secret[:half] + "..." + secret[-half:]


def mask_secret(secret: str) -> str:
    """Mask a secret for safe display (show first 4 + last 4 chars)."""
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]