"""Numeric feature extraction for ML anomaly detection on normalized events."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

SENSITIVE_PORTS = {22, 23, 445, 1433, 3306, 3389, 5432, 6379}
SUSPICIOUS_KEYWORDS = (
    "failed",
    "union",
    "select",
    "drop",
    "sudo",
    "mimikatz",
    "powershell",
    "base64",
    "bash -i",
    "nc -e",
    "shadow",
    "passwd",
    "nmap",
    "chmod 777",
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a log message (high entropy can indicate encoded payloads)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_features(event: dict[str, Any]) -> list[float]:
    """Return a fixed-length numeric feature vector for a normalized security event.

    Features:
    0. message length
    1. Shannon entropy
    2. special character ratio
    3. uppercase ratio
    4. failure status flag (0/1)
    5. sensitive destination port flag (0/1)
    6. suspicious keyword hit count
    7. has source IP flag (0/1)
    """
    msg = str(event.get("raw_message") or "")
    msg_len = len(msg)
    lowered = msg.lower()

    special_count = sum(1 for ch in msg if not ch.isalnum() and not ch.isspace())
    upper_count = sum(1 for ch in msg if ch.isupper())

    dest_port = event.get("dest_port") or event.get("source_port")
    is_sensitive_port = 1.0 if dest_port in SENSITIVE_PORTS else 0.0
    is_failure = 1.0 if str(event.get("status") or "").lower() == "failure" else 0.0
    keyword_hits = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lowered))
    has_source_ip = 1.0 if event.get("source_ip") else 0.0

    return [
        float(msg_len),
        round(shannon_entropy(msg), 4),
        round(special_count / max(msg_len, 1), 4),
        round(upper_count / max(msg_len, 1), 4),
        is_failure,
        is_sensitive_port,
        keyword_hits,
        has_source_ip,
    ]
