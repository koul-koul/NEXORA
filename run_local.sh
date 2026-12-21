#!/usr/bin/env bash
# Run the complete NEXORA app locally using SQLite (no Docker required).
# macOS / Linux counterpart of run_local.ps1.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "Creating .venv and installing backend requirements..."
  python3 -m venv .venv
  .venv/bin/pip install -r backend/requirements.txt
fi

export DATABASE_URL="${DATABASE_URL:-sqlite:///./nexora.db}"
cd backend
echo "Running database migrations on SQLite..."
../.venv/bin/alembic upgrade head
echo ""
echo "Starting NEXORA at http://127.0.0.1:8000/dashboard"
echo "Swagger API Docs at http://127.0.0.1:8000/docs"
echo "Press Ctrl+C to stop."
echo ""
exec ../.venv/bin/uvicorn app.main:app --reload
