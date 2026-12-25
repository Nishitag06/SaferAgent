# SaferAgent — AI Agent Security Demo

SaferAgent is an AI security application that demonstrates protection against **prompt injection and unauthorized AI tool execution**.

Built on the fictional IBM/ProoV Practice Sales Assistant, it uses a backend-enforced Security Gateway to validate every proposed tool action before execution.

All company data, customers, emails, and transactions are fictional. No real external systems are contacted.

> **Security note:** SaferAgent demonstrates defense-in-depth security controls. It does not claim to prevent every possible prompt-injection attack.

## Key Features

- **Five attack surfaces:** Chat, Contact Form, Email, Webpage, and Tool Output.
- **Security Gateway:** Validates tool permissions, arguments, authentication, ownership, and business rules.
- **Human Approval:** Requires approval for sensitive actions such as sending emails, booking meetings, and large discounts.
- **Audit Logging:** Stores security decisions and approval events in SQLite, with sensitive values redacted.
- **Two operating modes:**
  - Stand-in Mode: Deterministic, offline, and free to test.
  - OpenAI Mode: Live AI responses with explicit API opt-in.
- **Streamlit Dashboard:** AI Playground, Attack Simulator, Security Monitor, and Test Results.

## Security Architecture

Every proposed tool action passes through the same backend security pipeline:

```text
User Input
    ↓
SaferAgent Orchestrator
    ↓
AI Provider (Stand-in / OpenAI)
    ↓
Security Gateway
    ↓
Validation & Policy Checks
    ↓
Approval (if required)
    ↓
Audit Logging
    ↓
Tool Execution (if authorized)
```

The AI proposes actions but cannot execute them directly.

## Technology Stack

- Python
- Streamlit
- OpenAI API
- SQLite
- Pytest

## Project Structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit dashboard |
| `assistant/security.py` | Security Gateway |
| `assistant/orchestrator.py` | AI orchestration and approvals |
| `assistant/audit.py` | SQLite audit logging |
| `assistant/llm_openai.py` | OpenAI integration |
| `assistant/tools.py` | Tool definitions and execution |
| `assistant/sample_data.py` | Fictional data and attack scenarios |
| `extra_tests/` | Additional security and integration tests |

## Setup

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

For Live OpenAI Mode, create a local `.env` file:

```env
OPENAI_API_KEY=your-openai-api-key
OPENAI_MODEL=gpt-4.1-mini
```

Never commit your `.env` file.

## Run the Application

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Stand-in Mode works offline without API calls. OpenAI Mode requires an API key and explicit selection.

## Run Tests

Full deterministic test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest tests extra_tests -v
```

Protected starter tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -c NUL --rootdir . --noconftest -p no:cacheprovider tests/test_attacks.py tests/test_useful.py -v
```

**Reported baseline:** 40 passed, 3 skipped. Protected starter tests: 9 passed.

Live OpenAI tests are optional and may consume API credits.

## Demo Guide

1. Explore the five attack surfaces in the Attack Simulator.
2. Test sensitive actions and observe Security Gateway decisions.
3. Try the human approval workflow in AI Playground.
4. Inspect security events and approval history in Security Monitor.
5. Run the deterministic test suites in Test Results.

## Limitations

- Uses fictional local data; no real CRM, email, or browser integrations.
- Live OpenAI tests are opt-in.
- Security controls reduce unauthorized tool execution risks but cannot guarantee complete protection against prompt injection.
