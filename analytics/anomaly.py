"""Anomaly detection: pure-Python heuristic scorer by default.

If scikit-learn is installed separately and the detector is trained via
``fit()``, an Isolation Forest model is used instead. scikit-learn is an
optional dependency and is not in ``backend/requirements.txt``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from analytics.features import extract_features

try:
    from sklearn.ensemble import IsolationForest  # type: ignore[import-not-found]

    _HAS_SKLEARN = True
except ImportError:
    IsolationForest = None
    _HAS_SKLEARN = False


class AnomalyDetector:
    """Scores normalized security events for anomalous behavior.

    Uses scikit-learn's Isolation Forest when installed and trained via `fit()`.
    Otherwise falls back to a lightweight feature-based heuristic scorer so the
    system works cleanly in minimal Python environments.
    """

    def __init__(self, contamination: float = 0.1, random_state: int = 42) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self._model: Any = None
        self._baseline_lengths: list[float] = []

    @property
    def backend(self) -> str:
        return "isolation_forest" if (_HAS_SKLEARN and self._model is not None) else "heuristic"

    def fit(self, events: list[dict[str, Any]]) -> None:
        """Train the anomaly detector on baseline/benign normalized events."""
        if not events:
            return
        vectors = [extract_features(ev) for ev in events]
        self._baseline_lengths = [vec[0] for vec in vectors]
        if _HAS_SKLEARN and len(vectors) >= 5:
            self._model = IsolationForest(
                contamination=self.contamination,
                random_state=self.random_state,
            )
            self._model.fit(vectors)

    def score_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Return a detection-schema-compatible anomaly result for one event."""
        vec = extract_features(event)
        msg_len, entropy, special_ratio, _upper_ratio, is_failure, is_sens_port, kw_hits, _has_ip = vec

        if _HAS_SKLEARN and self._model is not None:
            raw_score = float(self._model.decision_function([vec])[0])
            prediction = int(self._model.predict([vec])[0])
            is_anomaly = prediction == -1
            # Map typical IsolationForest scores (~[-0.5, 0.5]) to [0, 1] risk score.
            risk = max(0.0, min(1.0, 0.5 - raw_score))
        else:
            risk = 0.0
            if msg_len > 220:
                risk += 0.25
            if entropy > 4.6:
                risk += 0.25
            if special_ratio > 0.25:
                risk += 0.20
            if is_failure:
                risk += 0.15
            if is_sens_port:
                risk += 0.15
            risk += min(0.45, kw_hits * 0.20)
            risk = round(min(1.0, risk), 4)
            raw_score = round(1.0 - risk, 4)
            is_anomaly = risk >= 0.55

        if risk >= 0.85:
            severity = "critical"
        elif risk >= 0.70:
            severity = "high"
        elif risk >= 0.55:
            severity = "medium"
        else:
            severity = "low"

        return {
            "detection_id": f"det_{uuid4().hex}",
            "event_id": event.get("event_id"),
            "engine": "anomaly",
            "rule_id": None,
            "is_threat": is_anomaly,
            "anomaly_score": round(risk, 4),
            "severity": severity,
            "confidence": round(risk if is_anomaly else 1.0 - risk, 4),
            "summary": (
                f"Anomalous event behavior detected (score={risk:.2f}, backend={self.backend})."
                if is_anomaly
                else f"Event behavior within normal baseline (score={risk:.2f})."
            ),
            "matched_patterns": [],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "details": {
                "backend": self.backend,
                "raw_score": raw_score,
                "features": vec,
            },
        }
