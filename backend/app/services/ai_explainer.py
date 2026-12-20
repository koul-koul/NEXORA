"""AI Explanation / Incident Report service with zero-cost offline fallback.

Supports optional external LLM APIs configured via `.env`:
- LLM_PROVIDER=gemini | openai
- LLM_API_KEY=<your-api-key>

If no provider/key is configured (or the external call fails), generates a
clear structured local report from the incident's alerts and attack graph so
demos always work offline without spending API tokens.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import httpx

from app.database.config import get_settings
from app.models.alert import Alert
from app.models.incident import Incident

_RECOMMENDATIONS: dict[str, str] = {
    "RULE_SSH_BRUTE_FORCE": "Temporarily block offending source IPs, enforce key-only SSH login, and review auth logs for successful logins.",
    "RULE_SQL_INJECTION": "Sanitize input using parameterized queries, inspect database query logs, and check WAF rules for the targeted endpoint.",
    "RULE_PRIV_ESC": "Audit sudoers and file permissions on the affected host, rotate compromised credentials, and isolate the host if needed.",
    "TRIE_ENCODED_CMD": "Inspect process execution trees on the host, quarantine suspicious scripts/binaries, and block outbound C2 connections.",
    "RULE_PORT_SCAN": "Rate-limit or block the scanning IP at the firewall and confirm only required service ports are exposed.",
}


def _build_local_summary(incident: Incident, alerts: list[Alert]) -> str:
    graph = incident.graph_data or {}
    nodes = graph.get("nodes", [])
    source_ips = sorted({str(n.get("label")) for n in nodes if n.get("type") == "source_ip"})
    hosts = sorted({str(n.get("label")) for n in nodes if n.get("type") == "host"})
    rules = Counter(a.rule_id for a in alerts if a.rule_id)

    lines = [
        f"Incident: {incident.title}",
        f"Severity: {incident.severity.upper()} | Status: {incident.status} | Alerts: {len(alerts)}",
    ]
    if hosts:
        lines.append(f"Affected hosts: {', '.join(hosts)}")
    if source_ips:
        lines.append(f"Source IPs: {', '.join(source_ips)}")
    if rules:
        rule_text = ", ".join(f"{rule} ({count}x)" for rule, count in rules.most_common())
        lines.append(f"Matched detections: {rule_text}")

    recs = [
        _RECOMMENDATIONS[rule]
        for rule in rules
        if rule in _RECOMMENDATIONS
    ]
    if not recs:
        recs.append("Review the linked event logs, validate source authenticity, and update triage status.")

    lines.append("Recommended actions:")
    for idx, rec in enumerate(recs, start=1):
        lines.append(f"{idx}. {rec}")
    return "\n".join(lines)


def _build_prompt(incident: Incident, alerts: list[Alert]) -> str:
    alert_lines = [
        f"- [{a.severity}] {a.engine} ({a.rule_id or 'n/a'}): {a.summary}"
        for a in alerts[:20]
    ]
    return (
        "You are a concise cybersecurity SOC analyst assistant. Summarize this incident "
        "in 3-5 bullet points including likely threat, impact, and recommended next actions.\n\n"
        f"Title: {incident.title}\n"
        f"Severity: {incident.severity}\n"
        f"Status: {incident.status}\n"
        f"Alerts ({len(alerts)}):\n" + "\n".join(alert_lines)
    )


def _call_external_llm(prompt: str, provider: str, api_key: str) -> str | None:
    provider_clean = provider.strip().lower()
    timeout = httpx.Timeout(15.0)
    try:
        with httpx.Client(timeout=timeout) as client:
            if provider_clean == "gemini":
                url = (
                    "https://generativelanguage.googleapis.com/v1beta/models/"
                    f"gemini-2.0-flash:generateContent?key={api_key}"
                )
                res = client.post(
                    url,
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                res.raise_for_status()
                data: dict[str, Any] = res.json()
                return (
                    data["candidates"][0]["content"]["parts"][0]["text"].strip()
                )
            if provider_clean == "openai":
                res = client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.2,
                    },
                )
                res.raise_for_status()
                data = res.json()
                return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return None
    return None


def generate_incident_explanation(
    incident: Incident,
    alerts: list[Alert],
) -> tuple[str, str]:
    """Return `(summary_text, source)` where source is `'llm'` or `'local_fallback'`."""
    settings = get_settings()
    if settings.llm_provider and settings.llm_api_key:
        prompt = _build_prompt(incident, alerts)
        llm_text = _call_external_llm(prompt, settings.llm_provider, settings.llm_api_key)
        if llm_text:
            return llm_text, "llm"
    return _build_local_summary(incident, alerts), "local_fallback"
