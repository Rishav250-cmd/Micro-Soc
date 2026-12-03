import os
from dotenv import load_dotenv

load_dotenv(override=True)

LLM_MODEL = os.getenv("LLM_MODEL", "gemini-3.8-flash")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.0"))
LLM_REQUEST_TIMEOUT_SECONDS = 8.0
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY", "")

# Actions that always require human-in-the-loop approval
HIGH_IMPACT_ACTIONS = {"block_ip"}

# Rishav's MCP Server
MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8001/mcp/tools")
USE_MOCK_MCP = os.getenv("USE_MOCK_MCP", "true").lower() == "true"

# Trisha's Investigation Agent
INVESTIGATION_API_URL = os.getenv("INVESTIGATION_API_URL", "http://localhost:8002/investigate")
USE_MOCK_INVESTIGATION = os.getenv("USE_MOCK_INVESTIGATION", "true").lower() == "true"

# Day 3 Retry & Fallback Config
MAX_RETRIES = int(os.getenv("MAX_RETRIES", "2"))
FALLBACK_ACTION_MAP = {
    "block_ip": "rate_limit",
    "rate_limit": "alert",
    "alert": None,
}
