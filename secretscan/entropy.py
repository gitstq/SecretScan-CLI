"""Entropy-based secret detection module for SecretScan-CLI."""

import math
import re
from collections import Counter
from typing import List, Tuple, Optional


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string.

    Higher entropy values (>4.5) suggest random strings like keys/tokens.
    """
    if not data:
        return 0.0

    total = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)

    return entropy


def find_high_entropy_strings(
    content: str,
    min_length: int = 20,
    max_length: int = 128,
    entropy_threshold: float = 4.5,
    char_blacklist: str = "",
) -> List[Tuple[str, int, float]]:
    """Find high-entropy strings in content.

    Args:
        content: The text content to scan.
        min_length: Minimum string length to consider.
        max_length: Maximum string length to consider.
        entropy_threshold: Minimum entropy value to flag.
        char_blacklist: Characters to exclude from matching.

    Returns:
        List of tuples: (matched_string, start_position, entropy_value)
    """
    results = []

    # Pattern to find potential secret strings (alphanumeric + common special chars)
    # This regex finds sequences that look like tokens/keys
    pattern = re.compile(
        r'["\'\`]?([A-Za-z0-9+/=_\-\.]{' + str(min_length) + r',' + str(max_length) + r'})["\'\`]?'
    )

    for match in pattern.finditer(content):
        candidate = match.group(1)

        # Skip if contains blacklisted chars
        if char_blacklist and any(c in candidate for c in char_blacklist):
            continue

        # Skip if it looks like base64 padding (too many = signs)
        if candidate.count("=") > len(candidate) * 0.3:
            continue

        # Skip if it's just a single repeated character
        if len(set(candidate)) <= 2:
            continue

        # Skip if it looks like a hex string (only 0-9 and a-f)
        if re.match(r'^[0-9a-fA-F]+$', candidate) and len(set(candidate)) <= 8:
            continue

        entropy = shannon_entropy(candidate)

        if entropy >= entropy_threshold:
            results.append((candidate, match.start(1), entropy))

    return results


def find_keyword_adjacent_secrets(
    content: str,
    keywords: Optional[List[str]] = None,
    min_length: int = 8,
    max_length: int = 128,
    entropy_threshold: float = 4.0,
) -> List[Tuple[str, str, int, float]]:
    """Find potential secrets near keywords like 'key', 'secret', 'token', etc.

    Args:
        content: The text content to scan.
        keywords: List of keywords to search near.
        min_length: Minimum secret length.
        max_length: Maximum secret length.
        entropy_threshold: Minimum entropy threshold.

    Returns:
        List of tuples: (keyword, secret_string, position, entropy)
    """
    if keywords is None:
        keywords = [
            "key", "secret", "token", "password", "passwd", "pwd",
            "auth", "api_key", "apikey", "api_secret", "apisecret",
            "access_key", "accesskey", "access_token", "accesstoken",
            "private_key", "privatekey", "app_secret", "appsecret",
            "密钥", "密码", "秘钥", "口令", "令牌",
        ]

    results = []
    for keyword in keywords:
        # Use case-insensitive search
        for match in re.finditer(re.escape(keyword), content, re.IGNORECASE):
            kw_end = match.end()
            # Look at the next 200 characters for a potential secret
            look_ahead = content[kw_end:kw_end + 200]

            # Try to extract a value after =, :, or space
            value_match = re.search(
                r'[\s]*[:=]\s*["\'\`]?([A-Za-z0-9+/=_\-.@!]{' + str(min_length) + r',' + str(max_length) + r'})["\'\`]?',
                look_ahead,
            )
            if value_match:
                secret = value_match.group(1)
                entropy = shannon_entropy(secret)
                if entropy >= entropy_threshold:
                    pos = kw_end + value_match.start(1)
                    results.append((keyword, secret, pos, entropy))

    return results


def is_likely_secret(
    text: str,
    min_entropy: float = 4.2,
    require_mixed_case: bool = True,
    require_digits: bool = True,
) -> bool:
    """Check if a string is likely to be a secret based on heuristics.

    Args:
        text: The string to check.
        min_entropy: Minimum entropy threshold.
        require_mixed_case: Whether to require both upper and lower case.
        require_digits: Whether to require at least one digit.

    Returns:
        True if the string is likely a secret.
    """
    if len(text) < 8:
        return False

    # Entropy check
    if shannon_entropy(text) < min_entropy:
        return False

    # Character diversity check
    unique_chars = len(set(text))
    if unique_chars < len(text) * 0.3:
        return False

    # Mixed case check
    if require_mixed_case:
        has_upper = any(c.isupper() for c in text)
        has_lower = any(c.islower() for c in text)
        if not (has_upper and has_lower):
            return False

    # Digit check
    if require_digits:
        if not any(c.isdigit() for c in text):
            return False

    return True


def entropy_score_to_confidence(entropy: float) -> str:
    """Convert entropy value to a confidence level string."""
    if entropy >= 5.5:
        return "very_high"
    elif entropy >= 5.0:
        return "high"
    elif entropy >= 4.5:
        return "medium"
    elif entropy >= 4.0:
        return "low"
    else:
        return "very_low"