"""Make the sibling response_agent package importable from backend/ runs."""

import sys
import os
from pathlib import Path


def ensure_repository_root_on_path() -> None:
    os.environ.setdefault("MCP_SERVER_URL", "http://localhost:8000/mcp/tools")
    # Use the backend's real tools by default; mock mode remains an explicit opt-in.
    os.environ.setdefault("USE_MOCK_MCP", "false")
    repository_root = str(Path(__file__).resolve().parents[2])
    if repository_root not in sys.path:
        sys.path.insert(0, repository_root)
