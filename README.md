# NEXORA

AI-based cybersecurity defense system that collects device logs, detects threats (rules, trie pattern matching, and Isolation Forest anomaly detection), correlates incidents into attack graphs, stores data in PostgreSQL, and presents alerts and reports in a React dashboard.

## Team Division of Labor

| Member | Role | Directory |
| --- | --- | --- |
| **Member 1** | Detection (parser, normalizer, rules, trie, engine) | `detection/` |
| **Member 2** | Analytics (features, anomaly detection, correlation, attack graph) | `analytics/` |
| **Member 3** | Backend API, Auth (JWT/RBAC), DB & Orchestration | `backend/` |
| **Member 4** | Frontend Dashboard (React + Tailwind CSS + D3/Cytoscape) | `frontend/` |
| **Shared** | JSON Event & Detection Contracts | `shared/` |

See [docs/architecture.md](docs/architecture.md), [docs/api_contract.md](docs/api_contract.md), and [docs/database_erd.md](docs/database_erd.md) for details.

## Local Setup (Backend — Member 3)

### Prerequisites
- Python 3.11+
- Git & GitHub CLI (`gh`)
- Docker Desktop (for PostgreSQL 16)

### 1. Create virtual environment & install packages
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```

### 2. Configure local environment
If `.env` does not exist yet:
```powershell
Copy-Item .env.example .env
```
Update `JWT_SECRET_KEY` and database credentials as needed (`.env` is gitignored).

### 3. Start PostgreSQL 16
```powershell
docker compose up -d
docker compose logs postgres
```

### 4. Run the FastAPI server
```powershell
cd backend
uvicorn app.main:app --reload
```
Verify in your browser or curl:
- Health check: `http://127.0.0.1:8000/api/v1/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### 5. Run backend tests
```powershell
pytest tests/backend
```

## GitHub Workflow

1. Create a **private** repository named `NEXORA`.
2. Make `develop` the default branch and invite Members 1, 2, and 4 as collaborators.
3. Never push features straight to `develop`. Create a feature branch, for example:
   ```powershell
   git init -b develop
   git add .
   git commit -m "chore: initial NEXORA scaffold"
   git remote add origin https://github.com/<your-username>/NEXORA.git
   git push -u origin develop

   git checkout -b feature/m3-stubs-and-contracts
   git push -u origin feature/m3-stubs-and-contracts
   ```
4. Open a Pull Request into `develop`, review, merge, and delete the feature branch.
5. Sync local `develop`:
   ```powershell
   git checkout develop
   git pull origin develop
   ```
