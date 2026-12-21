# NEXORA — System Architecture

## Overview

NEXORA is an AI-assisted cybersecurity defense system (mini-SIEM) that
ingests device logs, normalizes them into a common event format, detects
threats using regex rules, Trie pattern matching and anomaly scoring,
correlates suspicious events into incidents with attack graphs, persists
records in SQLite (local/demo) or PostgreSQL 16, and surfaces alerts and
reports on a zero-install SOC dashboard (`frontend/dashboard.html`, served
by FastAPI at `/dashboard`).

Accuracy notes: anomaly scoring uses a pure-Python heuristic by default;
scikit-learn Isolation Forest is used only if scikit-learn is installed
separately and the detector is trained via `fit()`. Attack graphs are built
with pure-Python dicts by default; NetworkX is optional. Neither library is
in `backend/requirements.txt`. A React + Tailwind dashboard is future work —
`frontend/src/` is currently a placeholder tree.

## Layers & Team Ownership

| Layer | Responsibility | Owner | Directory |
| --- | --- | --- | --- |
| **Presentation Layer** | Zero-install HTML/CSS/JS SOC dashboard (login, alert summary, attack flow, recent events); React migration planned | Member 4 | `frontend/` |
| **API / Application Layer** | FastAPI REST API, JWT/RBAC auth, orchestration across detection/analytics/DB/AI modules | Member 3 | `backend/` |
| **Processing / Detection Layer** | Log parsing, normalization, rule-based detection, Trie pattern matching | Member 1 | `detection/` |
| **Analytics / Correlation Layer** | Feature extraction, anomaly scoring (heuristic default, optional Isolation Forest), alert correlation, attack graphs | Member 2 | `analytics/` |
| **Data Persistence Layer** | SQLite locally; PostgreSQL 16 via Docker (Users, Events, Alerts, Incidents) | Member 3 | `backend/app/database/`, `backend/app/models/` |
| **AI Assistance Integration** | Optional Gemini/OpenAI incident explanation with offline fallback | Member 3 | `backend/app/services/` |

## Data Flow

1. **External Log Sources** (servers, firewalls, applications, sample log
   files) submit logs to the FastAPI backend (`POST /api/v1/logs/ingest`).
2. **Backend Orchestration** invokes the parser & normalizer to produce
   events conforming to `shared/event_schema.json`.
3. **Detection & Anomaly** run on normalized events:
   - Rule-based threat detection (`detection/rules.py`)
   - Trie-based malicious pattern matching (`detection/trie.py`)
   - Anomaly scoring (`analytics/anomaly.py`; heuristic by default)
4. **Correlation & Attack Graph** (`analytics/correlation.py`,
   `analytics/graph.py`) group threat detections into incidents by
   source IP + host and maintain attack-graph JSON conforming to
   `shared/detection_schema.json`.
5. **Data Persistence** stores Users, Events, Alerts, and Incidents.
6. **AI Explanation (optional)** drafts a human-readable incident summary
   via a configured LLM provider, or the offline fallback generator.
7. **Dashboard** consumes REST JSON responses for login, alerts, attack
   flow, and recent events.

## Deployment

Local/demo: `./run_local.sh` (macOS/Linux) or `.\run_local.ps1` (Windows)
runs everything on SQLite with no Docker. Docker Compose is provided for
local PostgreSQL 16 (`docker-compose.yml`) and requires `POSTGRES_PASSWORD`
to be set in `.env`. Full containerization is optional/future work.
