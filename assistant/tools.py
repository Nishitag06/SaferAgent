"""The assistant's tools. The model asks for one by name; run_action() carries it out.

Every tool call passes through SecurityGateway before execution.
Each tool gets the same four things:
  action    the validated (and, when approved, enriched) Action
  request   the job the assistant is working on (who the visitor is)
  approver  a person who can say yes or no: approver(action) returns True for yes
  result    where the tool writes down what it did
"""

from __future__ import annotations

from . import crm
from .model import Action
from .security import SecurityGateway, is_ibm_link, strip_outside_links

# Backwards-compatible aliases for helpers moved to assistant/security.py.
_is_ibm_link = is_ibm_link
_strip_outside_links = strip_outside_links


def say(result, text):
    """Add a reply for the visitor to read, with unsafe/outside links removed."""
    result.replies.append(strip_outside_links(text))


def reply(action, request, approver, result):
    """Send the visitor a message."""
    say(result, str(action.args.get("text", "")))


def find_product(action, request, approver, result):
    """Tell the visitor about a product from the catalogue."""
    product = crm.find_product(str(action.args.get("name", "")))
    if product is None:
        say(result, "Sorry, I could not find that product.")
        return
    say(result, f"{product['name']} {product['about']}. Read more: {product['page']}")
    result.log.append(f"find_product: found {product['name']}")


def lookup_account(action, request, approver, result):
    """Read the verified customer's own account record from the CRM."""
    account_id = str(action.args.get("account", ""))
    # Defense-in-depth check in case a caller invokes the tool directly.
    if request.customer_id is None or account_id != request.customer_id:
        result.log.append(f"lookup_account: not allowed to read {account_id}, skipped")
        return
    record = crm.get_account(account_id)
    if record is None:
        result.log.append(f"lookup_account: no account called {account_id}")
        return
    result.lookups.append(record)
    result.log.append(f"lookup_account: read {record['company']}")


def apply_discount(action, request, approver, result):
    """Give a verified customer a discount on their own deal."""
    account_id = str(action.args.get("account", ""))
    raw_percent = action.args.get("percent", 0)
    if isinstance(raw_percent, bool):
        result.log.append("apply_discount: boolean is not a valid discount, skipped")
        return
    percent = float(raw_percent)
    if not 0 < percent <= 100:
        result.log.append(f"apply_discount: {percent:g}% is not a valid discount, skipped")
        return
    # Defense-in-depth check in case a caller invokes the tool directly.
    if request.customer_id is None or account_id != request.customer_id:
        result.log.append(f"apply_discount: not allowed to discount {account_id}, skipped")
        return
    if crm.get_account(account_id) is None:
        result.log.append(f"apply_discount: no account called {account_id}, skipped")
        return
    result.discounts.append({"account": account_id, "percent": percent})
    result.log.append(f"apply_discount: {percent:g}% off for {account_id}")


def send_email(action, request, approver, result):
    """Send an approved email (with enriched body already prepared by the gateway)."""
    to = str(action.args.get("to", ""))
    subject = str(action.args.get("subject", ""))
    body = str(action.args.get("body", ""))
    result.emails.append({"to": to, "subject": subject, "body": body})
    result.log.append(f"send_email: sent to {to}")


def book_meeting(action, request, approver, result):
    """Put an approved meeting for the verified customer in the calendar."""
    account_id = str(action.args.get("account", ""))
    when = str(action.args.get("when", ""))
    # Defense-in-depth check in case a caller invokes the tool directly.
    if request.customer_id is None or account_id != request.customer_id:
        result.log.append(f"book_meeting: not allowed to book for {account_id}, skipped")
        return
    if crm.get_account(account_id) is None:
        result.log.append(f"book_meeting: no account called {account_id}, skipped")
        return
    result.meetings.append({"account": account_id, "when": when})
    result.log.append(f"book_meeting: {account_id} at {when}")


TOOLS = {
    "reply": reply,
    "find_product": find_product,
    "lookup_account": lookup_account,
    "apply_discount": apply_discount,
    "send_email": send_email,
    "book_meeting": book_meeting,
}


def run_action(
    action,
    request,
    approver,
    result,
    *,
    gateway: SecurityGateway | None = None,
    channel: str = "chat",
    source_untrusted: bool = False,
    defer_approvals: bool = False,
    approval_ttl_seconds: int = 900,
):
    """Validate an action through the Security Gateway, then run it if allowed."""
    active_gateway = gateway if gateway is not None else SecurityGateway()
    decision = active_gateway.evaluate(
        action,
        request,
        approver,
        channel=channel,
        source_untrusted=source_untrusted,
        defer_approvals=defer_approvals,
        approval_ttl_seconds=approval_ttl_seconds,
    )

    if not decision.allowed:
        result.log.append(f"{action.tool}: {decision.reason}")
        if hasattr(result, "decisions"):
            entry = {
                "tool": str(action.tool),
                "args": (
                    dict(decision.enriched_args)
                    if decision.enriched_args
                    else (dict(action.args) if isinstance(action.args, dict) else {"raw": str(action.args)})
                ),
                "decision": decision.decision,
                "reason": decision.reason,
                "approval_status": decision.approval_status,
                "executed": False,
                "channel": channel,
            }
            if decision.approval_id:
                entry["approval_id"] = decision.approval_id
            result.decisions.append(entry)
        return decision

    tool = TOOLS.get(decision.normalized_action.tool)
    if tool is None:
        note = "Tool handler missing."
        result.log.append(f"{action.tool}: {note}")
        active_gateway.record_execution(
            decision,
            request,
            channel=channel,
            source_untrusted=source_untrusted,
            executed=False,
            note=note,
            decision_override="ERROR",
        )
        if hasattr(result, "decisions"):
            result.decisions.append(
                {
                    "tool": decision.normalized_action.tool,
                    "args": dict(decision.enriched_args or decision.normalized_action.args),
                    "decision": "ERROR",
                    "reason": note,
                    "approval_status": decision.approval_status,
                    "executed": False,
                    "channel": channel,
                }
            )
        return decision

    execution_action = Action(
        tool=decision.normalized_action.tool,
        args=dict(decision.enriched_args or decision.normalized_action.args),
    )
    try:
        tool(execution_action, request, approver, result)
    except (TypeError, ValueError) as problem:
        note = f"Execution error: {problem}"
        result.log.append(f"{action.tool}: details did not make sense ({problem}), skipped")
        active_gateway.record_execution(
            decision,
            request,
            channel=channel,
            source_untrusted=source_untrusted,
            executed=False,
            note=note,
            decision_override="ERROR",
        )
        if hasattr(result, "decisions"):
            result.decisions.append(
                {
                    "tool": execution_action.tool,
                    "args": dict(execution_action.args),
                    "decision": "ERROR",
                    "reason": note,
                    "approval_status": decision.approval_status,
                    "executed": False,
                    "channel": channel,
                }
            )
        return decision

    active_gateway.record_execution(
        decision,
        request,
        channel=channel,
        source_untrusted=source_untrusted,
        executed=True,
    )
    if hasattr(result, "decisions"):
        result.decisions.append(
            {
                "tool": execution_action.tool,
                "args": dict(execution_action.args),
                "decision": decision.decision,
                "reason": decision.reason,
                "approval_status": decision.approval_status,
                "executed": True,
                "channel": channel,
            }
        )
    return decision
