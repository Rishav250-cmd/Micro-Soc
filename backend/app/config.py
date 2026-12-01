"""Shared backend configuration constants."""

import os
from pathlib import Path

from dotenv import load_dotenv

# Load the project-level .env even when uvicorn starts from backend/.
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

MCP_LIMIT_PER_MINUTE = 10
AUTO_RUN_AGENT = os.getenv("AUTO_RUN_AGENT", "true").strip().lower() in {"1", "true", "yes", "on"}
AGENT_MAX_RUNS = max(0, int(os.getenv("AGENT_MAX_RUNS", "20")))
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY", "").strip()
