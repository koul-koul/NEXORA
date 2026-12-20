# NEXORA — System Architecture

## Overview

NEXORA is an AI-based cybersecurity defense system that ingests device logs, normalizes them into a common event format, detects threats using rules, trie pattern matching, and ML anomaly detection, correlates suspicious events into attack graphs, persists records in PostgreSQL, and surfaces alerts and reports on a React dashboard.

## Layers & Team Ownership

| Layer | Responsibility | Owner | Directory |
| --- | --- | --- | --- |
| **Presentation Layer** | React.js + Tailwind CSS dashboard (Login, Alerts, Attack Graph, Reports; D3.js / Cytoscape.js) | Member 4 | `frontend/` |
| **API / Application Layer** | FastAPI REST API, JWT/RBAC auth, orchestration across detection/analytics/DB/AI modules | **Member 3** | `backend/` |
| **Processing / Detection Layer** | Log parsing, normalization, rule-based detection, trie pattern matching | Member 1 | `detection/` |
| **Analytics / Correlation Layer** | Feature extraction, Isolation Forest anomaly detection, event correlation, NetworkX attack graphs | Member 2 | `analytics/` |
| **Data Persistence Layer** | PostgreSQL 16 (Users, Events, Alerts, Incidents) | **Member 3** | `backend/app/database/`, `backend/app/models/` |
| **AI Assistance Integration** | Optional external LLM explanation / report generation (provider TBD) | **Member 3** (integration wrapper) | `backend/app/services/` |

## Data Flow

1. **External Log Sources** (servers, firewalls, applications, sample log files) submit logs to the FastAPI backend (`POST /api/v1/logs/ingest`).
2. **Backend Orchestration** invokes Member 1's parser & normalizer to produce events conforming to `shared/event_schema.json`.
3. **Detection & Anomaly** run on normalized events:
   - Rule-based threat detection (`detection/rules.py`)
   - Trie-based malicious pattern matching (`detection/trie.py`)
   - Isolation Forest anomaly detection (`analytics/anomaly.py`)
4. **Correlation & Attack Graph** (`analytics/correlation.py`, `analytics/graph.py`) relate suspicious events and produce correlated incident/graph data conforming to `shared/detection_schema.json`.
5. **Data Persistence** stores Users, Events, Alerts, and Incidents in PostgreSQL 16.
6. **AI Explanation (optional)** requests human-readable explanations, prioritization, and incident report drafts from an external LLM API when configured.
7. **Dashboard** consumes REST JSON responses for login, alerts, attack graphs, and reports.

## Deployment

Docker Compose is provided for local PostgreSQL 16 (`docker-compose.yml`). Full containerization is optional.
