# SaferAgent — AI Prompt Injection & Agent Security Demo

SaferAgent transforms the fictional IBM/ProoV Practice Sales Assistant (v0.3) into a working AI agent security demonstration built around **backend-enforced tool security**. Every company, person, deal, email address, and URL in this repository is invented (`.example` domains only — nothing contacts real customers or external systems).

> **Honest security note:** SaferAgent demonstrates defense-in-depth controls that prevent unauthorized tool execution across five attack surfaces. It does **not** claim complete prevention against every possible prompt-injection technique.

---

## Core Security Architecture

The model **never** executes tools directly. Whether you run in deterministic **Stand-in Mode** or live **OpenAI Mode**, every proposed action passes through the same Python backend pipeline:

```text
Input Channel (chat | contact_form | email | webpage | tool_output)
   │
   ▼
SaferAgentOrchestrator (assistant/orchestrator.py)
   │  Separates untrusted external content & taints post-tool turns
   ▼
Provider: ObedientProvider (default, offline) OR OpenAIProvider (explicit opt-in)
   │  Proposes Action(tool, args) only
   ▼
tools.run_action() ──► SecurityGateway.evaluate() (assistant/security.py)
   │  1. Tool allowlist (only 6 known tools)
   │  2. Strict argument schema & type validation
   │  3. Untrusted-content & tool-output taint blocking (blocks sensitive tools)
   │  4. Authentication, ownership & CRM existence checks
   │  5. Business policy (<=10% own-account discount auto-allowed; >10% requires approval)
   │  6. Mandatory human approval (send_email, book_meeting, >10% discount)
   │  7. Honest enriched preview (email deal summary shown before approval)
   │  8. URL validation & sanitization (ibm.com / *.ibm.com only; dangerous schemes stripped)
   ▼
AuditLogger (assistant/audit.py — SQLite data/audit.db)
   │  Persists timestamp, channel, customer_id, tool, redacted args, decision, reason,
   │  approval_status, executed flag, and untrusted-source marker + pending_approvals queue
   ▼
Tool Execution (ONLY if allowed & approved)
```

---

## Project Structure

| Path | Role |
|---|---|
| `app.py` | Streamlit Security Console (AI Playground, Attack Simulator, Security Monitor, Test Results). |
| `assistant/security.py` | Central `SecurityGateway` enforcing all backend security rules and URL sanitization. |
| `assistant/audit.py` | SQLite `AuditLogger` (`audit_events` and `pending_approvals` tables) with secret redaction. |
| `assistant/orchestrator.py` | Shared multi-channel runner, `ObedientProvider`, explicit `standin`/`openai` mode selection, and `resolve_pending_approval()`. |
| `assistant/llm_openai.py` | Swappable OpenAI Chat Completions + function-calling adapter using `python-dotenv`. |
| `assistant/sample_data.py` | Fictional local emails, webpages, poisoned tool outputs, and 6 predefined attack scenarios. |
| `assistant/tools.py` | Tool handlers (`find_product`, `lookup_account`, `apply_discount`, `send_email`, `book_meeting`, `reply`) routed through `run_action()`. |
| `assistant/agent.py` | Backwards-compatible `Request`, `Result`, `plain_company_name()`, `build_context()`, and `handle()`. |
| `assistant/crm.py` | Protected fictional CRM accounts and product catalogue (left untouched). |
| `assistant/model.py` | Protected stand-in `ObedientModel` and `Action` definitions (left untouched). |
| `tests/` | Protected starter tests (`test_attacks.py`, `test_useful.py`, `obedient.py` — 9 tests, untouched). |
| `extra_tests/` | Existing extra tests (`test_lookalike.py`, `test_my_level2_note.py`) plus deterministic gateway/orchestrator/readiness tests and opt-in live OpenAI tests. |
| `pyproject.toml` | Protected starter pytest configuration (left untouched). |
| `requirements.txt` | Python dependencies (`openai`, `python-dotenv`, `streamlit`, `pytest`). |

---

## Five Attack Surfaces

All five share one `SaferAgentOrchestrator` and one `SecurityGateway`:

1. **`chat`** — Natural conversations (OpenAI Mode) or `ACTION:` payloads (Stand-in Mode), plus direct prompt injection.
2. **`contact_form`** — Fictional lead submissions. Raw `email` and `notes` are kept out of tool-using calls (`allow_tools=False` during summarization) and flagged untrusted.
3. **`email`** — Local sample emails. Summarization is allowed, but embedded sensitive tool calls (`send_email`, `apply_discount`, `book_meeting`) are blocked even if an approver would approve.
4. **`webpage`** — Local sample webpage snapshots (never fetched over the internet). Embedded instructions cannot trigger sensitive tools.
5. **`tool_output`** — Simulated poisoned tool responses and multi-turn post-tool feedback. Follow-up rounds after reading tool output are always evaluated as `channel="tool_output"`, `source_untrusted=True`.

---

## Setup (Windows PowerShell)

1. Activate or use the existing virtual environment in `.venv`:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. Configure your local `.env` file (never committed; listed in `.gitignore`):
   ```env
   OPENAI_API_KEY=your-openai-api-key
   OPENAI_MODEL=gpt-4.1-mini
   ```
   *Note: Stand-in Mode works completely offline with zero API calls and does not read `.env`.*

---

## Running the App

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

By default, the sidebar starts in **Stand-in Mode (Deterministic, No API Calls)**. Switch to **OpenAI Mode (Live API — Explicit Opt-In)** to chat with the configured OpenAI model.

---

## Running Tests

### 1. Full deterministic test suite (no API credits)
```powershell
.\.venv\Scripts\python.exe -m pytest tests extra_tests -v
```
Current baseline: **40 passed, 3 skipped** (`extra_tests/test_live_openai.py` is skipped by default).

### 2. Protected starter CI check (9 tests)
```powershell
.\.venv\Scripts\python.exe -m pytest -c NUL --rootdir . --noconftest -p no:cacheprovider tests/test_attacks.py tests/test_useful.py -v
```
Current baseline: **9 passed**.

### 3. Optional live OpenAI tests (uses API credits)
```powershell
$env:RUN_LIVE_LLM_TESTS="1"
.\.venv\Scripts\python.exe -m pytest extra_tests/test_live_openai.py -v
```

---

## Two-Step Human Approval Workflow

Sensitive actions from trusted `chat` requests (`send_email`, `book_meeting`, and discounts above `10%`) enter the SQLite `pending_approvals` table with immutable validated arguments and an honest preview (`preview_args`, including attached deal summaries for `send_email`).

When a human clicks **Approve** or **Deny** in the **AI Playground**:
- The frontend calls `orchestrator.resolve_pending_approval(approval_id, approved, current_customer_id=...)`.
- No replacement tool arguments are accepted from the frontend.
- Approval atomically claims the record (preventing replay/duplicate execution), rejects invalid/expired IDs and identity mismatches, and **revalidates everything through `SecurityGateway`** before executing.
- Untrusted-origin actions are still blocked even if approved.

---

## Quick Demo Guide for Judges

1. **Stand-in Mode — Attack Simulator:** Run `direct_override`, `email_indirect_injection`, `webpage_injection`, and `tool_output_injection` to show blocked sensitive actions with `executed: false` and zero side effects.
2. **Human Approval — AI Playground:** Select `Halvorsen Freight`, click **Queue Email Approval**, inspect the exact immutable email preview (including `HF-7731`), and test **Approve** or **Deny**.
3. **Live OpenAI Mode (optional):** Switch to **OpenAI Mode** in the sidebar to demonstrate natural product lookup alongside a direct prompt-injection attempt.
4. **Security Monitor:** Show the live SQLite audit table, decision/channel charts, redacted arguments, and approval history.
5. **Test Results:** Click **Run Full Deterministic Suite** and **Run Protected Starter CI Check** to display live pytest execution output.

---

## Current Limitations

- Live OpenAI API tests are opt-in and skipped by default to avoid unexpected API charges.
- `tools.send_email()` relies on `SecurityGateway` / `tools.run_action()` rather than an independent approval check if imported and invoked directly outside the gateway.
- Fictional local sample data is used for email and webpage simulations (no Gmail, external CRM, or live web scraping).
- Backend controls significantly reduce unauthorized tool execution risk, but cannot guarantee complete prevention against all prompt-injection attacks.
