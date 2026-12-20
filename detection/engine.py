"""Unified Member 1 detection engine combining parser, normalizer, rules, and Trie."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from detection.normalizer import normalize_event
from detection.parser import parse_log
from detection.rules import DetectionRule, evaluate_rules
from detection.trie import PatternTrie, build_default_trie

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class DetectionEngine:
    """End-to-end log parsing, normalization, rule evaluation, and Trie matching."""

    def __init__(
        self,
        rules: list[DetectionRule] | None = None,
        trie: PatternTrie | None = None,
    ) -> None:
        self.rules = rules
        self.trie = trie if trie is not None else build_default_trie()

    def process_raw_log(
        self,
        raw_message: str,
        *,
        source_type: str = "server",
        host: str = "unknown-host",
        overrides: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Return `(normalized_event, detection_results)` conforming to shared schemas."""
        parsed = parse_log(raw_message, source_type=source_type, host=host)
        if overrides:
            for key, value in overrides.items():
                if value is not None:
                    parsed[key] = value
        normalized = normalize_event(parsed)
        detections = self.detect(normalized)

        if detections:
            top_severity = max(
                (str(d["severity"]) for d in detections),
                key=lambda sev: _SEVERITY_RANK.get(sev, 1),
            )
            if not (overrides and overrides.get("severity")):
                normalized["severity"] = top_severity
            if not (overrides and overrides.get("event_type")):
                normalized["event_type"] = str(detections[0]["event_type"])

        return normalized, detections

    def detect(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """Run rule-based and Trie-based detectors on a normalized event."""
        now_iso = datetime.now(timezone.utc).isoformat()
        results: list[dict[str, Any]] = []

        for rule_hit in evaluate_rules(event, self.rules):
            results.append(
                {
                    "detection_id": f"det_{uuid4().hex}",
                    "event_id": event.get("event_id"),
                    "timestamp": now_iso,
                    **rule_hit,
                }
            )

        raw_message = str(event.get("raw_message") or "")
        for trie_hit in self.trie.search(raw_message):
            results.append(
                {
                    "detection_id": f"det_{uuid4().hex}",
                    "event_id": event.get("event_id"),
                    "engine": "trie",
                    "rule_id": trie_hit["rule_id"],
                    "is_threat": True,
                    "severity": trie_hit["severity"],
                    "confidence": 0.90,
                    "event_type": trie_hit["event_type"],
                    "summary": trie_hit["summary"],
                    "matched_patterns": [trie_hit["pattern"]],
                    "details": {"matched_pattern": trie_hit["pattern"]},
                    "timestamp": now_iso,
                }
            )

        return results
