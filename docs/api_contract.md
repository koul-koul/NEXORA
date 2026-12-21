# NEXORA — API Contract (v1)

Base URL (local dev): `http://127.0.0.1:8000/api/v1`  
Interactive Swagger UI: `http://127.0.0.1:8000/docs`  
Backend version: **`0.3.0`**

> All endpoints except `GET /health`, `POST /auth/login`, and first-user `POST /auth/register` require a Bearer JWT header:  
> `Authorization: Bearer <access_token>`

---

## Health

### `GET /api/v1/health`
Public health check. Returns `{ "status": "ok", "service": "nexora-backend", "version": "0.1.0" }`.

---

## Authentication & RBAC

### `POST /api/v1/auth/register`
- **First user ever:** Public bootstrap — automatically assigned role `admin`.
- **After first user:** Requires authenticated **`admin`**.
- **Body:** `{ "username": "analyst1", "email": "analyst1@nexora.local", "password": "StrongPassword123!", "role": "analyst" }`
- **201:** `UserResponse` (`id`, `username`, `email`, `role`, `is_active`, `created_at`).
- **401 / 403 / 409:** Missing token, non-admin caller, or duplicate username/email.

### `POST /api/v1/auth/login`
- **Body:** `{ "username": "admin", "password": "StrongPassword123!" }`
- **200:** `{ "access_token": "<jwt>", "token_type": "bearer", "username": "admin", "role": "admin" }`
- **401:** Invalid credentials or inactive user.

### `GET /api/v1/auth/me`
- Requires valid JWT. Returns the current user's `UserResponse`.

### `GET /api/v1/auth/users`
- Requires **`admin`**. Returns `list[UserResponse]`.

---

## Log Ingestion & Pipeline

### `POST /api/v1/logs/ingest`
- Requires **`analyst`** or **`admin`**.
- Persists the event, runs detection (`backend/app/services/pipeline.py`), creates `Alert` records, and groups threats into an open `Incident` with attack-graph `nodes` and `edges`.
- **Body:**
  ```json
  {
    "source_type": "server",
    "host": "web-01",
    "raw_message": "Failed password for root from 203.0.113.10 port 51234 ssh2",
    "metadata": {}
  }
  ```
- **202:** `{ "status": "accepted", "event": EventResponse, "alerts": AlertResponse[], "incident_id": "<uuid or null>" }`

---

## Events

- **`GET /api/v1/events`** — Query params: `severity`, `host`, `source_type`, `limit` (1–500), `offset`. Returns `list[EventResponse]`.
- **`GET /api/v1/events/{event_id}`** — Returns `EventResponse` or `404`.

---

## Alerts

- **`GET /api/v1/alerts`** — Query params: `severity`, `status`, `engine`, `limit`, `offset`. Returns `list[AlertResponse]`.
- **`GET /api/v1/alerts/{alert_id}`** — Returns `AlertResponse` or `404`.
- **`PATCH /api/v1/alerts/{alert_id}`** — Body: `{ "status": "open" | "investigating" | "resolved" | "false_positive" }`. Returns updated `AlertResponse`.

---

## Incidents, Attack Graph & AI Explanation

- **`GET /api/v1/incidents`** — Query params: `severity`, `status`, `limit`, `offset`. Returns `list[IncidentResponse]`.
- **`GET /api/v1/incidents/{incident_id}`** — Returns `IncidentResponse` or `404`.
- **`GET /api/v1/incidents/{incident_id}/graph`** — Returns `{ "incident_id", "title", "severity", "nodes": [...], "edges": [...] }` as JSON for visualization clients.
- **`PATCH /api/v1/incidents/{incident_id}`** — Body (any subset): `{ "status": "open" | "contained" | "resolved", "severity": "low" | "medium" | "high" | "critical", "assigned_to": "<user_uuid>" }`. Returns updated `IncidentResponse`.
- **`POST /api/v1/incidents/{incident_id}/explain`** — Generates & saves `ai_summary` on the incident. Uses `LLM_PROVIDER` (`gemini` / `openai`) + `LLM_API_KEY` from `.env` when configured, or falls back to a deterministic offline summary (`source: "local_fallback"`).
