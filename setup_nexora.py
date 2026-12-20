#!/usr/bin/env python3
"""Create the standard NEXORA monorepo directory structure."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent

DIRECTORIES = [
    "frontend/src/components",
    "frontend/src/pages",
    "frontend/src/services",
    "frontend/src/hooks",
    "frontend/src/graphs",
    "backend/app/api/v1",
    "backend/app/auth",
    "backend/app/models",
    "backend/app/schemas",
    "backend/app/services",
    "backend/app/database",
    "detection",
    "analytics",
    "shared",
    "tests/detection",
    "tests/analytics",
    "tests/backend",
    "tests/integration",
    "sample_logs",
    "docs",
]

PLACEHOLDER_FILES = [
    # Member 1 - Detection
    "detection/__init__.py",
    "detection/parser.py",
    "detection/normalizer.py",
    "detection/rules.py",
    "detection/trie.py",
    "detection/engine.py",
    # Member 2 - Analytics
    "analytics/__init__.py",
    "analytics/features.py",
    "analytics/anomaly.py",
    "analytics/correlation.py",
    "analytics/graph.py",
    # Member 3 - Backend packages
    "backend/app/__init__.py",
    "backend/app/api/__init__.py",
    "backend/app/api/v1/__init__.py",
    "backend/app/auth/__init__.py",
    "backend/app/models/__init__.py",
    "backend/app/schemas/__init__.py",
    "backend/app/services/__init__.py",
    "backend/app/database/__init__.py",
    # Keep empty test / log directories tracked in git
    "tests/detection/.gitkeep",
    "tests/analytics/.gitkeep",
    "tests/backend/.gitkeep",
    "tests/integration/.gitkeep",
    "sample_logs/.gitkeep",
    # Member 4 - Frontend placeholders
    "frontend/src/components/.gitkeep",
    "frontend/src/pages/.gitkeep",
    "frontend/src/services/.gitkeep",
    "frontend/src/hooks/.gitkeep",
    "frontend/src/graphs/.gitkeep",
]


def setup_nexora() -> None:
    for rel_dir in DIRECTORIES:
        (ROOT / rel_dir).mkdir(parents=True, exist_ok=True)

    for rel_file in PLACEHOLDER_FILES:
        file_path = ROOT / rel_file
        if not file_path.exists():
            file_path.write_text("", encoding="utf-8")

    print(f"NEXORA directory structure ready at: {ROOT}")


if __name__ == "__main__":
    setup_nexora()
