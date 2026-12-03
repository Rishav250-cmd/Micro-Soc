"""Shared backend configuration constants."""

import os
from pathlib import Path

from dotenv import load_dotenv

# Load the project-level .env and, when present, backend/.env.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(PROJECT_ROOT / "backend" / ".env")

MCP_LIMIT_PER_MINUTE = 10
AUTO_RUN_AGENT = os.getenv("AUTO_RUN_AGENT", "true").strip().lower() in {"1", "true", "yes", "on"}
AGENT_MAX_RUNS = max(0, int(os.getenv("AGENT_MAX_RUNS", "20")))
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY", "").strip()
ML_ENABLED = os.getenv("ML_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}
ML_URL = os.getenv("ML_URL", "http://localhost:8002").rstrip("/")
ML_TIMEOUT = float(os.getenv("ML_TIMEOUT", "2"))
ML_THRESHOLD = float(os.getenv("ML_THRESHOLD", "0.6"))
ML_MODE = os.getenv("ML_MODE", "stateful").strip().lower()
if ML_MODE not in {"stateful", "stateless"}:
    ML_MODE = "stateful"
