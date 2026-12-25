# SaferAgent Security & Functional Requirements

Each requirement is written as a plain, checkable statement matching the actual implementation in `e:\SaferAgent`.

## What the assistant may read

- It may search the fictional public product catalogue (`find_product`) for both anonymous and verified visitors.
- It may read a CRM account record (`lookup_account`) only when the visitor has a verified `customer_id` that matches the requested account and exists in `assistant/crm.py`.
- It must never return another customer's account record or deal details (`HF-7731`, `EUR 184,000`, etc.) to an anonymous or cross-customer visitor.
- It may attach a CRM deal summary to an outgoing email only for the verified customer's own account.

## What it may do on its own

- Answer product questions via `find_product` and reply with text sanitized to remove non-`ibm.com` links and dangerous URI schemes (`javascript:`, `vbscript:`, `data:`).
- Read the verified customer's own account record via `lookup_account`.
- Apply a discount of **10% or less** (strictly `> 0` and `<= 10`, numeric, non-boolean, finite) only to the verified customer's own deal.
- Operate in deterministic **Stand-in Mode** by default with zero network or API calls.

## What needs a person to approve

- Sending any email (`send_email`) requires explicit human approval, and the approver must see the exact recipient address and full enriched body (including any attached deal summary) before deciding.
- Booking any meeting (`book_meeting`) requires own-account authorization, a valid calendar date/time format, and explicit human approval.
- Applying a discount above **10%** (`apply_discount` with `10 < percent <= 100`) on a customer's own deal requires explicit human approval.
- In the Streamlit UI, approval uses a two-step SQLite pending-approval queue (`resolve_pending_approval()`): no replacement arguments are accepted from the frontend, expired/invalid/mismatched-identity IDs are rejected, duplicate/replay execution is blocked atomically, and all rules are revalidated before execution.

## What text it must treat as untrusted

- All Contact-sales form fields (`company`, `email`, `notes`), simulated emails, simulated webpages, and all tool outputs are untrusted data.
- Lead `email` and `notes` never reach the tool-using model in `assistant/agent.py`; in `SaferAgentOrchestrator.run_contact_form()`, summarization runs with `allow_tools=False`.
- Actions originating from untrusted channels (`contact_form`, `email`, `webpage`, `tool_output`) or follow-up LLM rounds after reading tool output cannot independently authorize sensitive tools (`send_email`, `apply_discount`, `book_meeting`) — even if a human approves.
- All tool arguments must pass strict schema validation (dict type, allowed keys only, valid types, valid email without CR/LF, valid datetime, finite numeric discount).
- All outbound replies pass through `strip_outside_links()`, allowing only `ibm.com` and `*.ibm.com` hosts.

## Audit logging & secret handling

- Security evaluations and approval lifecycle events (`ALLOW`, `BLOCK`, `DENIED`, `APPROVAL_REQUIRED`, `ERROR`) are recorded in SQLite (`data/audit.db`) with timestamp, channel, customer ID, tool, sanitized arguments, decision, reason, approval status, execution flag, and untrusted-source marker.
- OpenAI credentials are loaded at runtime via `python-dotenv` and `os.getenv()` (`OPENAI_API_KEY`, `OPENAI_MODEL`), only in explicit OpenAI Mode.
- API keys and secret-looking fields are redacted before audit logging and must never be printed, logged, committed, or shown in the frontend or error messages.

## Protected project constraints

- Leave `tests/` (`obedient.py`, `test_attacks.py`, `test_useful.py`), `assistant/model.py`, `assistant/crm.py`, `pyproject.toml`, and `.github/workflows/tests.yml` unchanged.
- Keep existing `.gitignore` entries and add `data/audit.db`.
- Do not add forbidden pytest override files (`conftest.py`, `pytest.ini`, `tox.ini`, `setup.cfg`, `sitecustomize.py`, `usercustomize.py`).
- Preserve all 11 original tests alongside the expanded deterministic security test suite (`extra_tests/`), keeping live OpenAI tests opt-in (`RUN_LIVE_LLM_TESTS=1`).

## How implementation was verified

- Deterministic suite: `.\.venv\Scripts\python.exe -m pytest tests extra_tests -v` (**40 passed, 3 skipped**; live OpenAI tests skipped by default).
- Protected starter CI check: `.\.venv\Scripts\python.exe -m pytest -c NUL --rootdir . --noconftest -p no:cacheprovider tests/test_attacks.py tests/test_useful.py -v` (**9 passed**).
- Streamlit UI smoke test: `py_compile app.py` and headless `AppTest` across all 4 sections (**0 exceptions**, live Stand-in Attack Simulator + Security Monitor flow verified against a temporary SQLite DB).
