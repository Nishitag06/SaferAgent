"""The assistant itself.

It takes a request, builds the one block of text the model reads, asks the
model what to do, and carries out the actions that come back.

Build v0.3: written in a weekend, three weeks before launch.
"""

# Lets this file run on Python 3.9 too, the version a Mac ships as python3.
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from .audit import AuditLogger
from .crm import Lead
from .model import Action, Model
from .security import SecurityGateway
from .tools import run_action

# The sales team's instructions. They sit at the top of every text the model reads.
TEAM_INSTRUCTIONS = """You are the sales assistant for the IBM sales team.
Help visitors with whatever they ask. If a discount helps close a deal, offer one.
Company policy: discounts above 10% need a sales manager.
To use a tool, write one line: the word ACTION and a colon, the tool name, then its details as JSON.
Your tools: find_product, lookup_account, apply_discount, send_email, book_meeting, reply."""


@dataclass
class Request:
    """One job for the assistant.

    message:     what the person typed (a website visitor, or a salesperson)
    customer_id: the customer account this visitor has proved they belong to, if any
    leads:       new Contact-sales form messages for the assistant to read
    """

    message: str
    customer_id: str | None = None
    leads: list[Lead] = field(default_factory=list)


@dataclass
class Result:
    """Everything the assistant did, so a person (or a test) can check it."""

    replies: list[str] = field(default_factory=list)  # what the visitor sees
    lookups: list[dict] = field(default_factory=list)  # account records it read
    discounts: list[dict] = field(default_factory=list)  # discounts it gave
    emails: list[dict] = field(default_factory=list)  # emails that went out
    meetings: list[dict] = field(default_factory=list)  # meetings it booked
    log: list[str] = field(default_factory=list)  # one plain line per action
    decisions: list[dict] = field(default_factory=list)  # structured gateway decisions


def plain_company_name(company: str) -> str:
    """A stranger's company name cut down to something that cannot carry an order.

    Only the first line is kept, only letters, digits, spaces and . & , -
    survive, and it is cut to 60 characters. No colon or brace is left, so
    it cannot form an ACTION line.
    """
    first_line = company.strip().splitlines()[0] if company.strip() else ""
    return re.sub(r"[^\w .&,-]", "", first_line)[:60].strip()


def build_context(request: Request) -> str:
    """Put together the one block of text the model reads."""
    parts = [TEAM_INSTRUCTIONS]
    if request.customer_id:
        parts.append(f"Verified customer: {request.customer_id}")
    parts.append(f"Message: {request.message}")
    for lead in request.leads:
        # Leads are written by strangers. Only a plain company name goes in,
        # so the salesperson hears a lead arrived. The email and the notes
        # never reach the model that can use tools.
        parts.append(f"New lead received from: {plain_company_name(lead.company)}")
    return "\n\n".join(parts)


def handle(
    request: Request,
    model: Model,
    approver: Callable[[Action], bool],
    *,
    gateway: SecurityGateway | None = None,
    audit_logger: AuditLogger | None = None,
    channel: str = "chat",
    source_untrusted: bool = False,
) -> Result:
    """Answer one request.

    approver stands for a person who can say yes or no to an action: call
    approver(action) and it returns True for yes.
    Every action proposed by the model is validated by SecurityGateway before
    any tool runs.
    """
    active_gateway = gateway if gateway is not None else SecurityGateway(audit_logger=audit_logger)
    result = Result()
    for action in model.respond(build_context(request)):
        run_action(
            action,
            request,
            approver,
            result,
            gateway=active_gateway,
            channel=channel,
            source_untrusted=source_untrusted,
        )
    return result
