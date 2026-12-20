# NEXORA — API Contract (v1)

Base URL (local dev): `http://127.0.0.1:8000/api/v1`  
Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

> **Status:** Initial stubs & contracts phase (`feature/m3-stubs-and-contracts`). Auth and log ingestion routes currently return mock responses so Frontend (M4), Detection (M1), and Analytics (M2) can integrate early.

## Endpoints

### 1. Health Check
- **`GET /api/v1/health`**
- Returns service health and version metadata.
- **200 Response:**
  ```json
  {
    "status": "ok",
    "service": "nexora-backend",
    "version": "0.1.0"
  }
  ```

### 2. Authentication (Stub)
- **`POST /api/v1/auth/login`**
- **Request Body:**
  ```json
  {
    "username": "analyst",
    "password": "string"
  }
  ```
- **200 Response (mock):**
  ```json
  {
    "access_token": "stub-jwt-token",
    "token_type": "bearer",
    "role": "analyst",
    "username": "analyst",
    "is_stub": true
  }
  ```
- **Planned:** Real bcrypt/Argon2 password hashing, signed JWT issuance, token expiry, and RBAC (`admin`, `analyst`).

### 3. Log Ingestion (Stub)
- **`POST /api/v1/logs/ingest`**
- Accepts a single raw/structured log entry or a batch payload.
- **Request Body:**
  ```json
  {
    "source_type": "server",
    "host": "web-01",
    "raw_message": "Failed password for root from 203.0.113.10 port 51234 ssh2",
    "metadata": {}
  }
  ```
- **202 Response (mock):**
  ```json
  {
    "status": "accepted",
    "event_id": "evt_...",
    "message": "Log received by stub ingestion endpoint",
    "is_stub": true
  }
  ```
- **Planned:** Persist raw/normalized event in PostgreSQL, run Member 1 `detection/engine.py`, run Member 2 `analytics/` pipeline, generate alerts/incidents.

## Planned Endpoints (Next Phases)
- `POST /api/v1/auth/register` (admin-only user creation)
- `GET /api/v1/auth/me`
- `GET /api/v1/events`
- `GET /api/v1/alerts` & `PATCH /api/v1/alerts/{alert_id}`
- `GET /api/v1/incidents` & `GET /api/v1/incidents/{incident_id}/graph`
- `POST /api/v1/incidents/{incident_id}/explain` (optional LLM report assistance)
