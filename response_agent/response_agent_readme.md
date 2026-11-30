# MicroSOC — Response Agent

**Owner:** Vaibhav  
**Role:** Agentic Response System, Human-in-the-Loop Approval, MCP Action Execution, and Retry/Recovery

---

## Overview

The **Response Agent** is the decision-making and orchestration layer of MicroSOC. It takes security detections from the hybrid detection engine (rules + LSTM), determines the appropriate containment action (`alert`, `rate_limit`, or `block_ip`), enforces human-in-the-loop approval for high-impact actions, executes responses via MCP tools, and handles retries or fallback actions if an execution fails.

---

## Folder Structure

```text
response_agent/
├── __init__.py       # Package initializer
├── agent.py          # Main entry point (process_detection)
├── graph.py          # LangGraph workflow & checkpointer
├── state.py          # TypedDict state schema for the graph
├── decision.py       # LLM decision node with structured output
├── approval.py       # Human-in-the-loop interrupt/resume & Approval API (Day 2)
├── actions.py        # MCP tool calling for alert, block_ip, rate_limit (Day 2)
├── retry.py          # Retry & fallback logic for failed actions (Day 3)
├── prompts.py        # System and user prompt templates
├── schemas.py        # Pydantic models (Detection, Recommendation)
├── config.py         # Environment variables & guardrail constants
└── README.md         # This file
```

---

## Data Contracts

### Input: `Detection` (from Rishav / Varish)
```json
{
  "event_id": "evt_001",
  "ip": "192.168.1.50",
  "attack_type": "SQL Injection",
  "severity": "critical",
  "score": 0.96,
  "reason": "UNION SELECT payload detected in /login query parameter"
}
```

### Output: `Recommendation` (to Rishav / Dashboard)
```json
{
  "incident_id": "inc_evt_001",
  "action": "block_ip",
  "reason": "High-confidence SQL Injection (0.96) targeting /login endpoint.",
  "needs_approval": true
}
```

---

## Setup & Running Locally

### 1. Install Dependencies
From the `MicroSOC/` root directory:
```powershell
pip install langgraph langchain-google-genai pydantic python-dotenv
```

### 2. Configure Environment Variables
Create a `.env` file in the `MicroSOC/` root (do not commit this file):
```env
GOOGLE_API_KEY=your_actual_api_key_here
LLM_MODEL=gemini-2.5-flash
LLM_TEMPERATURE=0.0
```

### 3. Run the Test Suite
From the `MicroSOC/` root directory:
```powershell
python -m tests.test_response_agent
```

---

## 3-Day Execution Plan

### Day 1 — Foundation & v1 Agent (Completed)
- [x] Set up LangGraph agent framework with `MemorySaver` checkpointer (`graph.py`, `state.py`, `config.py`).
- [x] Define and share `Recommendation` JSON schema (`shared/schemas/recommendation_schema.json` & `schemas.py`).
- [x] Build v1 Response Agent (`decision.py`, `prompts.py`, `agent.py`) with structured output and hard guardrails for high-impact actions.
- [x] Verify end-to-end decision flow using 5 mock detections (`tests/test_response_agent.py`).
- **Handoff:** Shared `Recommendation` format with Rishav.

### Day 2 — Actions, Human Approval & MCP Integration
- [ ] Implement action execution paths for `alert`, `rate_limit`, and `block_ip` (`actions.py`).
- [ ] Add LangGraph human-in-the-loop interrupt/resume workflow for high-impact actions (`approval.py`).
- [ ] Expose Approval API endpoints so Trisha's dashboard Approve/Reject buttons can resume paused workflows.
- [ ] Connect two-way with Rishav's MCP tools (trigger tools and capture execution results).
- [ ] Switch from fake detections to Rishav's rule-based detections.
- **Dependencies:** Needs detections & MCP tools from Rishav.
- **Handoff:** Approval API to Trisha.

### Day 3 — Full Integration, Resilience & Bonus
- [ ] Run full pipeline on real hybrid detections (rules + LSTM).
- [ ] Integrate Trisha's Investigation Agent to enrich recommendations with evidence-based threat explanations.
- [ ] Implement retry and fallback logic (`retry.py`) if an MCP tool call fails or is unavailable.
- [ ] **Bonus (if core demo is ready):** Expand into multi-agent collaboration (specialized investigation, risk assessment, response planning, and reporting agents).
- **Dependencies:** Needs Investigation Agent from Trisha.
- **Handoff:** Final working agent flow for end-to-end demo.

---

## Team Integration Points

| Teammate | Direction | Interface |
| :--- | :--- | :--- |
| **Rishav** | Incoming (Day 2) | Rule + LSTM `Detection` events; MCP tool execution results |
| **Rishav** | Outgoing (Day 1–2) | `Recommendation` schema; MCP tool calls (`alert`, `block_ip`, `rate_limit`) |
| **Trisha** | Incoming (Day 3) | Investigation Agent threat explanations |
| **Trisha** | Outgoing (Day 2–3) | Approval API for Dashboard Approve / Reject buttons |