"""Trie data structure for fast case-insensitive malicious pattern matching."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class _TrieNode:
    children: dict[str, _TrieNode] = field(default_factory=dict)
    is_end: bool = False
    pattern: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)


class PatternTrie:
    """Prefix-tree matcher supporting multi-pattern scanning in a single text pass."""

    def __init__(self) -> None:
        self._root = _TrieNode()

    def insert(
        self,
        pattern: str,
        *,
        rule_id: str = "TRIE_MATCH",
        severity: str = "high",
        event_type: str = "suspicious_pattern",
        summary: str | None = None,
    ) -> None:
        key = pattern.lower()
        node = self._root
        for ch in key:
            node = node.children.setdefault(ch, _TrieNode())
        node.is_end = True
        node.pattern = pattern
        node.metadata = {
            "rule_id": rule_id,
            "severity": severity,
            "event_type": event_type,
            "summary": summary or f"Malicious pattern '{pattern}' matched via Trie.",
        }

    def search(self, text: str) -> list[dict[str, str]]:
        """Scan `text` for every inserted pattern and return unique matches."""
        lowered = text.lower()
        length = len(lowered)
        seen: set[str] = set()
        matches: list[dict[str, str]] = []

        for start in range(length):
            node = self._root
            pos = start
            while pos < length and lowered[pos] in node.children:
                node = node.children[lowered[pos]]
                if node.is_end and node.pattern and node.pattern not in seen:
                    seen.add(node.pattern)
                    matches.append({"pattern": node.pattern, **node.metadata})
                pos += 1

        return matches


def build_default_trie() -> PatternTrie:
    """Create a Trie preloaded with common attack/malware signatures."""
    trie = PatternTrie()
    signatures = [
        ("powershell -enc", "TRIE_ENCODED_CMD", "high", "suspicious_execution", "Encoded PowerShell command detected."),
        ("base64 -d", "TRIE_ENCODED_CMD", "high", "suspicious_execution", "Base64 decode execution detected."),
        ("/bin/bash -i", "TRIE_REVERSE_SHELL", "critical", "reverse_shell", "Interactive bash reverse shell signature detected."),
        ("nc -e", "TRIE_REVERSE_SHELL", "critical", "reverse_shell", "Netcat reverse shell signature detected."),
        ("mimikatz", "TRIE_CRED_DUMP", "critical", "credential_dump", "Credential dumping tool signature detected."),
        ("rm -rf /", "TRIE_DESTRUCTIVE_CMD", "critical", "destructive_command", "Destructive filesystem wipe command detected."),
        ("/etc/shadow", "TRIE_SENSITIVE_FILE", "high", "sensitive_file_access", "Attempt to access password shadow file detected."),
        ("xp_cmdshell", "TRIE_SQL_RCE", "critical", "sql_rce", "SQL Server command execution signature detected."),
        ("<script>", "TRIE_XSS", "medium", "xss_attempt", "Cross-site scripting payload signature detected."),
        ("../etc/passwd", "TRIE_PATH_TRAVERSAL", "high", "path_traversal", "Directory traversal attempt detected."),
    ]
    for pattern, rule_id, severity, event_type, summary in signatures:
        trie.insert(
            pattern,
            rule_id=rule_id,
            severity=severity,
            event_type=event_type,
            summary=summary,
        )
    return trie
