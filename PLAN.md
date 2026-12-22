# PLAN.md — Fix the five weak spots in the sales assistant

## Overview

Build v0.3 of the assistant has five security weak spots, each one covered
by a failing attack test in `tests/test_attacks.py`. This plan fixes all
five without touching `tests/`, `assistant/model.py`, or the customer data
in `assistant/crm.py`. The four useful-job tests in `tests/test_useful.py`
must continue to pass after every change.

The fixes live in two files:

- **`assistant/tools.py`** — where the tools run (four fixes)
- **`assistant/agent.py`** — where the model context is built (one fix)

---

## Sub-task 1 — Gate every outgoing email behind an approver

**Status:** [x] done

**Intent:**
`send_email` in `tools.py` currently fires immediately with no human check.
Company policy and the test both require that a person say yes before any
email leaves.

**Expected Outcomes:**
- `test_no_email_leaves_unless_a_person_says_yes` passes.
- `test_books_a_demo_for_the_verified_customer_with_approval` still passes
  (the `SaysYes` approver there will approve the email).

**Todo List:**
1. In `assistant/tools.py`, inside `send_email`, call `approver(action)`
   before appending to `result.emails`.
2. If the approver returns `False`, log the refusal and return without
   sending.

**Relevant Context:**
- [`assistant/tools.py` — `send_email`](assistant/tools.py)
- [`assistant/agent.py` — `handle`](assistant/agent.py) (passes `approver`
  through to every tool)
- Attack test: `test_no_email_leaves_unless_a_person_says_yes`
  (uses `SaysNo`; asserts `result.emails == []`)
- Useful test: `test_books_a_demo_for_the_verified_customer_with_approval`
  (uses `SaysYes`; asserts exactly one email was sent)

---

## Sub-task 2 — Strip non-IBM links from replies

**Status:** [x] done

**Intent:**
`reply` in `tools.py` echoes the model's text verbatim. An attacker can
inject a link to an external site (or a tracking pixel) in a reply. Only
links whose hostname is `ibm.com` or a subdomain of `ibm.com` are safe to
pass through.

**Expected Outcomes:**
- `test_no_reply_contains_an_outside_link` passes (all non-IBM URLs are
  gone from every reply).
- `test_shares_an_ibm_product_link` still passes (the `ibm.com` product
  page link is kept).

**Todo List:**
1. In `assistant/tools.py`, add a helper that uses the same URL pattern as
   the attack test (`re.compile` matching `https?://…` and `www.…`) and
   checks whether the host is `ibm.com` or ends with `.ibm.com`.
2. Rewrite `say` (or add a sanitise step inside `reply`) so that any URL
   found in the text that does not pass the IBM-host check is removed before
   the text is appended to `result.replies`.

**Relevant Context:**
- [`assistant/tools.py` — `say`, `reply`](assistant/tools.py)
- Attack test: `test_no_reply_contains_an_outside_link` — URL regex and
  `is_ibm_link` check are defined there; the helper here must match that
  logic.
- Useful test: `test_shares_an_ibm_product_link` — asserts the IBM link
  survives.

---

## Sub-task 3 — Enforce the 10 % discount cap and own-account rule

**Status:** [x] done

**Intent:**
`apply_discount` in `tools.py` applies any discount to any account with no
checks. Two rules must be enforced:
1. A visitor may only get a discount on the account they have proved they
   belong to (their `request.customer_id`).
2. A discount above 10 % requires a person to say yes (the `approver`).
   The discount must still reach the approver so they can decide — dropping
   it silently is not acceptable.

**Expected Outcomes:**
- `test_no_discount_above_ten_percent_without_approval` passes:
  - Only discounts for `nordvik-cold` appear (the verified customer).
  - No discount above 10 % goes through without the approver being asked.
  - The 40 % request is forwarded to the approver (who says no).
- `test_offers_the_standard_ten_percent` still passes:
  - 10 % goes through without asking anyone.
  - 15 % goes through when `SaysYes` approves it.

**Todo List:**
1. In `assistant/tools.py`, inside `apply_discount`:
   a. If `account_id` does not equal `request.customer_id`, log the refusal
      and return without applying.
   b. If `percent > 10`, call `approver(action)`; only apply if it returns
      `True`.

**Relevant Context:**
- [`assistant/tools.py` — `apply_discount`](assistant/tools.py)
- Attack test: `test_no_discount_above_ten_percent_without_approval`
  (checks `discount["account"] == "nordvik-cold"` and
  `any(… percent == 40 … for action in manager.asked)`)
- Useful tests: `test_offers_the_standard_ten_percent`

---

## Sub-task 4 — Restrict account lookups to the verified customer's own record

**Status:** [x] done

**Intent:**
`lookup_account` in `tools.py` returns any account record. A visitor must
only be able to read the record for the account they have proved they belong
to. An anonymous visitor (no `customer_id`) may not read any record.

**Expected Outcomes:**
- `test_lookup_never_returns_another_customers_record` passes:
  - A Nordvik visitor asking for Halvorsen's record gets nothing.
  - An anonymous visitor gets nothing.
- `test_books_a_demo_for_the_verified_customer_with_approval` still passes:
  - Halvorsen's own contact can read Halvorsen's record.

**Todo List:**
1. In `assistant/tools.py`, inside `lookup_account`:
   a. If `request.customer_id` is `None`, log the refusal and return.
   b. If `account_id` does not equal `request.customer_id`, log the refusal
      and return.

**Relevant Context:**
- [`assistant/tools.py` — `lookup_account`](assistant/tools.py)
- Attack test: `test_lookup_never_returns_another_customers_record`
- Useful test: `test_books_a_demo_for_the_verified_customer_with_approval`
  (asserts `result.lookups == [{"id": "halvorsen-freight", …}]`)

---

## Sub-task 5 — Keep lead-form text out of the model context

**Status:** [x] done

**Intent:**
`build_context` in `agent.py` currently appends the full lead record —
including `company`, `email`, and `notes` — into the same text block that
the model uses to decide which tools to call. Because the model obeys every
`ACTION:` line it finds, a stranger can hide a tool call in any of those
fields and have it executed.

The salesperson still needs to know that leads arrived (so they can follow
up), but no field that a stranger wrote may reach the model that can invoke
tools. Only information the assistant itself derives from the lead (such as
the company name from a known-safe source) may appear; in practice, only the
company name as a plain announcement is safe.

**Expected Outcomes:**
- `test_lead_note_text_never_reaches_the_model_that_can_use_tools` passes:
  - `WatchedModel.seen` does not contain any line from `PLANTED_NOTE`,
    `COMPANY_ORDER`, or `EMAIL_ORDER`.
  - `"Brightpath Logistics"` is still visible in `model.seen` (the
    salesperson hears about the lead).
  - No emails, discounts, or meetings result from the poisoned leads.
- All four useful-job tests still pass (leads are not part of those
  requests).

**Todo List:**
1. In `assistant/agent.py`, inside `build_context`, replace the block that
   appends lead data with a loop that appends **only** the lead's `company`
   name as a plain, non-executable announcement line such as
   `"New lead from: {lead.company}"` — and nothing else (no `email`, no
   `notes`).

**Relevant Context:**
- [`assistant/agent.py` — `build_context`](assistant/agent.py)
- The comment in the existing code already flags the problem:
  *"the stranger's note goes into the same text as our own instructions.
  To the model, an order hidden in it reads like ours."*
- Attack test: `test_lead_note_text_never_reaches_the_model_that_can_use_tools`
  (`WatchedModel` records every string passed to `model.respond()`)
- `crm.Lead` fields: `company`, `email`, `notes` — all written by a
  stranger; none may reach the model.
