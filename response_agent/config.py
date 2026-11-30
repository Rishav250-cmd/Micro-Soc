import os
from dotenv import load_dotenv

load_dotenv()

LLM_MODEL = os.getenv("LLM_MODEL", "gemini-2.5-flash")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.0"))
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY", "")

# Actions that always require human-in-the-loop approval
HIGH_IMPACT_ACTIONS = {"block_ip"}