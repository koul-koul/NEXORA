# NEXORA — AI-Based Cybersecurity Defense System

NEXORA is a mini-SIEM built as a college team project. It ingests security
logs, detects threats with rule-based detection, Trie pattern matching and
anomaly scoring, correlates related alerts into incidents with attack-flow
graphs, and explains incidents in plain language — all behind an
authenticated SOC dashboard.

> **Screenshot:** _TODO — add a dashboard screenshot/GIF here (sign-in →
> alert summary → attack flow). No placeholder image is committed on purpose._

## What it does

```text
logs (SSH/syslog · firewall · HTTP · JSON)
  → parse + normalize to a shared event schema
  → detect: regex rules + Trie patterns + anomaly scoring
  → correlate alerts into incidents (grouped by source IP + host)
  → persist events / alerts / incidents + attack graph
  → SOC dashboard + AI incident explanation (offline fallback)
```

## Key features

- **Log ingestion & normalization** — parsers for JSON, SSH/syslog, firewall
  and HTTP log lines, normalized to `shared/event_schema.json`.
- **Detection** — configurable regex rule engine (SSH brute force, SQL
  injection, privilege escalation, port scan, blocked sensitive ports) plus
  a Trie for malicious-pattern matching.
- **Anomaly scoring** — feature extraction (message length, Shannon entropy,
  special-character ratio, failure/sensitive-port/keyword signals) scored by
  a pure-Python heuristic by default. If scikit-learn is installed separately
  and the detector is trained via `fit()`, an Isolation Forest model is used
  instead; scikit-learn is an optional dependency and is not required.
- **Correlation & attack graphs** — threat detections are correlated into
  incidents grouped by source IP + host, with attack-graph JSON
  (`nodes`/`edges`) built with pure-Python dicts (NetworkX optional, not
  required).
- **Backend API** — FastAPI with routers for health, auth, logs, events,
  alerts and incidents; JWT authentication, Argon2 password hashing and
  role-based access control (admin/analyst); dark-themed Swagger UI at
  `/docs`.
- **Persistence** — SQLAlchemy models (User, Event, Alert, Incident) with
  Alembic migrations; SQLite for local/demo runs, PostgreSQL 16 via Docker
  Compose for a production-style setup.
- **AI incident explanation** — optional Gemini/OpenAI provider via `.env`,
  with a deterministic offline fallback so demos never depend on API keys.
- **SOC dashboard** — a zero-install `frontend/dashboard.html` served by
  FastAPI at `/dashboard`: sign-in, alert summary with severity bars,
  attack-flow view (Source → Detection Layer → Target Host) and recent
  events. A React + Tailwind frontend is planned future work; the
  `frontend/src/` tree is currently a placeholder.

## Tech stack

Python 3.11+ · FastAPI · SQLAlchemy · Alembic · PostgreSQL 16 / SQLite ·
JWT + Argon2 · Docker Compose (Postgres) · vanilla HTML/CSS/JS dashboard ·
pytest

## Quickstart (SQLite, no Docker)

Prerequisite: Python 3.11+.

**macOS / Linux**

```bash
./run_local.sh
```

**Windows (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
.\run_local.ps1
```

The scripts create/use a local SQLite database, run Alembic migrations and
start the server. Then open:

- Dashboard: <http://127.0.0.1:8000/dashboard>
- Swagger API docs: <http://127.0.0.1:8000/docs>
- Health check: <http://127.0.0.1:8000/api/v1/health>

The first account you register becomes the admin.

### Manual run

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt
export DATABASE_URL=sqlite:///./nexora.db   # PowerShell: $env:DATABASE_URL="sqlite:///./nexora.db"
cd backend
alembic upgrade head
uvicorn app.main:app --reload
```

## Demo (seed sample attacks)

With the server running, seed the synthetic attack logs in `sample_logs/`
(SSH brute force, SQL injection, port scan/firewall denies, plus benign
traffic — all using RFC 5737 documentation IP addresses):

```bash
NEXORA_DEMO_PASSWORD='choose-a-demo-password' python scripts/seed_demo.py
```

On a fresh database this creates the `demo_admin` account (first user =
admin), ingests every sample log through the real pipeline, and prints how
many alerts/incidents were created. Sign in at `/dashboard` as `demo_admin`
to see the alert summary and attack flow, then open an incident and request
its AI explanation.

## PostgreSQL via Docker (optional)

```bash
cp .env.example .env   # then replace every change-me value
docker compose up -d   # requires POSTGRES_PASSWORD in .env; no default
cd backend && alembic upgrade head && uvicorn app.main:app --reload
```

## Architecture & project structure

See [docs/architecture.md](docs/architecture.md),
[docs/api_contract.md](docs/api_contract.md) and
[docs/database_erd.md](docs/database_erd.md).

```text
detection/   log parser, normalizer, regex rules, Trie, detection engine
analytics/   feature extraction, anomaly scoring, correlation, attack graph
backend/     FastAPI app, auth (JWT/RBAC), SQLAlchemy models, pipeline
frontend/    dashboard.html (shipped SOC console); src/ = future React app
shared/      JSON event & detection contracts
sample_logs/ synthetic demo logs + seeding notes
scripts/     demo seeding script
tests/       pytest suites (detection, analytics, backend)
```

## Tests

```bash
python -m pytest tests -q
```

15 tests cover detection, analytics/correlation, auth/RBAC, core APIs,
database models, AI explanation fallback and the dashboard.

> _TODO (repo owner): add the GitHub Actions workflow in
> `.github/workflows/ci.yml` (pytest on push/PR to `develop`). It could not
> be committed by the automation app, which lacks the `workflows`
> permission; the ready-to-paste YAML is in the showcase-polish PR._

## Team & roles

College team project — _TODO: replace placeholders with real names before
showcasing._

| Member | Role | Directory |
| --- | --- | --- |
| _TODO: name_ | Detection (parser, normalizer, rules, Trie, engine) | `detection/` |
| _TODO: name_ | Analytics (features, anomaly scoring, correlation, attack graph) | `analytics/` |
| _TODO: name_ | Backend API, auth (JWT/RBAC), DB & orchestration | `backend/` |
| _TODO: name_ | Frontend dashboard | `frontend/` |

_TODO: institute / course / semester, and each member's exact contribution._

## Limitations & future work

- React + Tailwind dashboard (current dashboard is a single HTML file).
- Optional scikit-learn Isolation Forest / NetworkX paths are implemented
  behind fallbacks but are not installed by default or trained on real data.
- Batch/API log ingestion only; no streaming agent or syslog listener yet.
- No measured detection-accuracy benchmark yet.

## License

_TODO: no license has been chosen yet. Add a LICENSE file once the team /
institute agrees on one; until then, all rights reserved by the authors._
