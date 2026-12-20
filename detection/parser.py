"""Log parser for common security log formats (JSON, SSH/syslog, firewall, HTTP)."""

from __future__ import annotations

import json
import re
from typing import Any

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SSH_FAIL_RE = re.compile(
    r"Failed\s+\S+\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_OK_RE = re.compile(
    r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_FW_RE = re.compile(
    r"(?P<action>DENY|DROP|BLOCK|ALLOW)\s+(?P<proto>TCP|UDP|ICMP)?\s*(?:SRC=)?(?P<src>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<sport>\d+))?\s+(?:->|DST=)\s*(?P<dst>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<dport>\d+))?",
    re.IGNORECASE,
)
_HTTP_RE = re.compile(
    r'(?P<ip>(?:\d{1,3}\.){3}\d{1,3}).*"(?P<method>GET|POST|PUT|DELETE|PATCH)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})',
    re.IGNORECASE,
)


def parse_log(
    raw_message: str,
    *,
    source_type: str = "server",
    host: str = "unknown-host",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse a raw log line into a structured dictionary ready for normalization."""
    parsed: dict[str, Any] = {
        "source_type": source_type,
        "host": host,
        "raw_message": raw_message,
        "source_ip": None,
        "dest_ip": None,
        "source_port": None,
        "dest_port": None,
        "protocol": None,
        "username": None,
        "event_type": "general_log",
        "action": None,
        "status": "unknown",
        "metadata": dict(extra or {}),
    }

    stripped = raw_message.strip()

    # 1. JSON log line
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                for key in (
                    "source_type",
                    "host",
                    "source_ip",
                    "dest_ip",
                    "source_port",
                    "dest_port",
                    "protocol",
                    "username",
                    "event_type",
                    "action",
                    "status",
                    "timestamp",
                ):
                    if key in obj and obj[key] is not None:
                        parsed[key] = obj[key]
                parsed["metadata"].update(
                    obj.get("metadata", {}) if isinstance(obj.get("metadata"), dict) else {}
                )
                return parsed
        except json.JSONDecodeError:
            pass

    # 2. SSH failed / accepted login
    m_fail = _SSH_FAIL_RE.search(stripped)
    if m_fail:
        parsed.update(
            {
                "source_type": source_type or "auth",
                "username": m_fail.group("user"),
                "source_ip": m_fail.group("ip"),
                "source_port": int(m_fail.group("port")) if m_fail.group("port") else None,
                "protocol": "SSH",
                "event_type": "failed_login",
                "action": "login",
                "status": "failure",
            }
        )
        return parsed

    m_ok = _SSH_OK_RE.search(stripped)
    if m_ok:
        parsed.update(
            {
                "source_type": source_type or "auth",
                "username": m_ok.group("user"),
                "source_ip": m_ok.group("ip"),
                "source_port": int(m_ok.group("port")) if m_ok.group("port") else None,
                "protocol": "SSH",
                "event_type": "successful_login",
                "action": "login",
                "status": "success",
            }
        )
        return parsed

    # 3. Firewall event
    m_fw = _FW_RE.search(stripped)
    if m_fw:
        fw_action = m_fw.group("action").lower()
        parsed.update(
            {
                "source_type": "firewall",
                "protocol": (m_fw.group("proto") or "TCP").upper(),
                "source_ip": m_fw.group("src"),
                "dest_ip": m_fw.group("dst"),
                "source_port": int(m_fw.group("sport")) if m_fw.group("sport") else None,
                "dest_port": int(m_fw.group("dport")) if m_fw.group("dport") else None,
                "action": "deny" if fw_action in {"deny", "drop"} else fw_action,
                "event_type": "firewall_block" if fw_action in {"deny", "drop", "block"} else "firewall_allow",
                "status": "failure" if fw_action in {"deny", "drop", "block"} else "success",
            }
        )
        return parsed

    # 4. HTTP access log
    m_http = _HTTP_RE.search(stripped)
    if m_http:
        status_code = int(m_http.group("status"))
        parsed.update(
            {
                "source_type": "application",
                "source_ip": m_http.group("ip"),
                "protocol": "HTTP",
                "event_type": "http_request",
                "action": "allow" if status_code < 400 else "deny",
                "status": "success" if status_code < 400 else "failure",
            }
        )
        parsed["metadata"]["method"] = m_http.group("method")
        parsed["metadata"]["path"] = m_http.group("path")
        parsed["metadata"]["http_status"] = status_code
        return parsed

    # 5. Fallback: extract first IP if present
    m_ip = _IP_RE.search(stripped)
    if m_ip:
        parsed["source_ip"] = m_ip.group(0)

    return parsed
