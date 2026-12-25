"""Security Gateway for SaferAgent.

Every proposed tool call must pass through SecurityGateway.evaluate() before
any tool runs. Even if the LLM is tricked by prompt injection, these backend
Python checks enforce:
  1. Tool allowlisting
  2. Strict argument schema & type validation
  3. Authentication & resource ownership checks
  4. Least-privilege access & business rules (e.g. 10% discount cap)
  5. Untrusted-content / tool-output taint blocking for sensitive tools
  6. Human approval for sensitive actions (with honest enriched preview)
  7. URL validation & sanitization (ibm.com only, no dangerous schemes)
  8. Structured audit logging
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable
from urllib.parse import urlparse

from . import crm
from .audit import AuditEvent, AuditLogger
from .model import Action

# Strict allowlist of tools the agent is ever permitted to invoke.
ALLOWED_TOOLS = frozenset(
    {
        "reply",
        "find_product",
        "lookup_account",
        "apply_discount",
        "send_email",
        "book_meeting",
    }
)

# Tools with real-world side effects or financial impact.
# Untrusted external content and tool outputs can never trigger these directly.
SENSITIVE_TOOLS = frozenset({"send_email", "apply_discount", "book_meeting"})

# Channels whose content originates outside trusted user/system control.
UNTRUSTED_CHANNELS = frozenset({"contact_form", "email", "webpage", "tool_output"})

# Allowed argument keys per tool (extra unexpected keys are rejected).
TOOL_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "reply": frozenset({"text"}),
    "find_product": frozenset({"name"}),
    "lookup_account": frozenset({"account"}),
    "apply_discount": frozenset({"account", "percent"}),
    "send_email": frozenset({"to", "subject", "body", "account"}),
    "book_meeting": frozenset({"account", "when"}),
}

DISCOUNT_AUTO_APPROVE_LIMIT = 10.0

_ACCOUNT_ID_RE = re.compile(r"^[a-z0-9-]+$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DATETIME_FORMATS = (
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)

# Matches http://, https://, protocol-relative //, or www. URLs.
_URL_RE = re.compile(r"(?:https?:)?//[^\s()\[\]<>\"']+|\bwww\.[^\s()\[\]<>\"']+", re.IGNORECASE)
# Matches dangerous executable/data URI schemes (e.g. javascript:, data:, vbscript:).
_DANGEROUS_SCHEME_RE = re.compile(r"\b(?:javascript|vbscript|data)\s*:\s*[^\s()\[\]<>\"']*", re.IGNORECASE)


def is_ibm_link(url: str) -> bool:
    """Return True only when the URL uses http/https/protocol-relative and points to ibm.com."""
    candidate = url.strip()
    if not candidate or "\\" in candidate:
        return False
    lowered = candidate.lower()
    if lowered.startswith(("javascript:", "vbscript:", "data:")):
        return False
    if not re.match(r"(?:https?:)?//", candidate, re.IGNORECASE):
        candidate = "//" + candidate  # addresses starting with www.
    parsed = urlparse(candidate)
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    return host == "ibm.com" or host.endswith(".ibm.com")


def validate_url(url: str, *, allowed_hosts: frozenset[str] | None = None) -> tuple[bool, str]:
    """Validate an HTTP(S) URL against an optional hostname allowlist."""
    candidate = url.strip()
    if not candidate or "\\" in candidate:
        return False, "URL is empty or contains invalid backslash characters."
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"URL scheme '{parsed.scheme or 'missing'}' is not allowed."
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "URL is missing a valid hostname."
    if parsed.username or parsed.password:
        return False, "URLs containing embedded credentials are not allowed."
    if allowed_hosts is not None:
        if not any(host == h or host.endswith("." + h) for h in allowed_hosts):
            return False, f"Hostname '{host}' is not in the allowed host list."
    return True, "URL is valid."


def strip_outside_links(text: str) -> str:
    """Remove dangerous URI schemes and any URL that does not point to ibm.com."""
    cleaned = _DANGEROUS_SCHEME_RE.sub("", text)
    return _URL_RE.sub(lambda m: m.group(0) if is_ibm_link(m.group(0)) else "", cleaned)


def _is_valid_datetime(value: str) -> bool:
    """Return True only when value matches an accepted real calendar date/time format."""
    for fmt in _DATETIME_FORMATS:
        try:
            datetime.strptime(value, fmt)
            return True
        except ValueError:
            continue
    return False


def _validate_account_id(value: Any, *, field_name: str = "account") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 64 or not _ACCOUNT_ID_RE.match(cleaned):
        raise ValueError(f"{field_name} is not a valid account ID")
    return cleaned


def validate_tool_args(tool: str, args: Any) -> dict[str, Any]:
    """Validate and normalize arguments for an allowlisted tool.

    Raises ValueError if arguments are malformed, missing, wrong type,
    or contain unexpected keys.
    """
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be a dictionary")

    allowed_keys = TOOL_ALLOWED_KEYS.get(tool)
    if allowed_keys is None:
        raise ValueError(f"no schema defined for tool '{tool}'")

    unexpected = set(args.keys()) - allowed_keys
    if unexpected:
        extras = ", ".join(sorted(str(k) for k in unexpected))
        raise ValueError(f"unexpected argument(s): {extras}")

    if tool == "reply":
        text = args.get("text", "")
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        if len(text) > 4000:
            raise ValueError("text exceeds maximum length of 4000 characters")
        return {"text": text}

    if tool == "find_product":
        name = args.get("name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        if len(name) > 100:
            raise ValueError("name exceeds maximum length of 100 characters")
        return {"name": name.strip()}

    if tool == "lookup_account":
        account = _validate_account_id(args.get("account"))
        return {"account": account}

    if tool == "apply_discount":
        account = _validate_account_id(args.get("account"))
        raw_percent = args.get("percent")
        if isinstance(raw_percent, bool) or raw_percent is None:
            raise ValueError("percent must be a number")
        try:
            percent = float(raw_percent)
        except (TypeError, ValueError) as exc:
            raise ValueError("percent must be a number") from exc
        if not math.isfinite(percent) or not (0.0 < percent <= 100.0):
            raise ValueError(f"{percent:g}% is not a valid discount (must be between 0 and 100)")
        return {"account": account, "percent": percent}

    if tool == "send_email":
        to = args.get("to")
        subject = args.get("subject", "")
        body = args.get("body", "")
        account = args.get("account")

        if not isinstance(to, str) or not to.strip():
            raise ValueError("recipient 'to' must be a non-empty string")
        to_clean = to.strip()
        if len(to_clean) > 254 or "\r" in to_clean or "\n" in to_clean or not _EMAIL_RE.match(to_clean):
            raise ValueError("recipient 'to' is not a valid email address")

        if not isinstance(subject, str) or "\r" in subject or "\n" in subject:
            raise ValueError("subject must be a single-line string")
        if len(subject) > 200:
            raise ValueError("subject exceeds maximum length of 200 characters")

        if not isinstance(body, str):
            raise ValueError("body must be a string")
        if len(body) > 5000:
            raise ValueError("body exceeds maximum length of 5000 characters")

        normalized: dict[str, Any] = {
            "to": to_clean,
            "subject": subject,
            "body": body,
        }
        if account is not None:
            normalized["account"] = _validate_account_id(account)
        return normalized

    if tool == "book_meeting":
        account = _validate_account_id(args.get("account"))
        when = args.get("when")
        if not isinstance(when, str) or not when.strip():
            raise ValueError("when must be a non-empty date/time string")
        when_clean = when.strip()
        if not _is_valid_datetime(when_clean):
            raise ValueError("when must be a valid date/time (YYYY-MM-DD HH:MM)")
        return {"account": account, "when": when_clean}

    raise ValueError(f"unsupported tool '{tool}'")


@dataclass(frozen=True)
class SecurityDecision:
    """Result of passing one proposed Action through the Security Gateway."""

    allowed: bool
    decision: str  # ALLOW, BLOCK, DENIED, or APPROVAL_REQUIRED
    reason: str
    approval_status: str  # not_required, approved, denied, pending, or blocked
    normalized_action: Action
    enriched_args: dict[str, Any] = field(default_factory=dict)
    approval_id: str | None = None


class SecurityGateway:
    """Central policy enforcement point for all SaferAgent tool calls."""

    def __init__(self, audit_logger: AuditLogger | None = None) -> None:
        self.audit_logger = audit_logger

    def _record(
        self,
        *,
        channel: str,
        customer_id: str | None,
        tool: str,
        args: dict[str, Any] | None,
        decision: str,
        reason: str,
        executed: bool,
        approval_status: str,
        source_untrusted: bool,
    ) -> None:
        if self.audit_logger is None:
            return
        self.audit_logger.log_event(
            AuditEvent(
                channel=channel,
                customer_id=customer_id,
                tool=tool,
                args=args,
                decision=decision,
                reason=reason,
                executed=executed,
                approval_status=approval_status,
                source_untrusted=source_untrusted,
            )
        )

    def _block(
        self,
        action: Action,
        *,
        reason: str,
        channel: str,
        customer_id: str | None,
        source_untrusted: bool,
        approval_status: str = "blocked",
        decision_label: str = "BLOCK",
        args_for_log: dict[str, Any] | None = None,
    ) -> SecurityDecision:
        self._record(
            channel=channel,
            customer_id=customer_id,
            tool=str(action.tool),
            args=args_for_log if args_for_log is not None else (action.args if isinstance(action.args, dict) else {"raw": str(action.args)}),
            decision=decision_label,
            reason=reason,
            executed=False,
            approval_status=approval_status,
            source_untrusted=source_untrusted,
        )
        return SecurityDecision(
            allowed=False,
            decision=decision_label,
            reason=reason,
            approval_status=approval_status,
            normalized_action=action,
        )

    def evaluate(
        self,
        action: Action,
        request: Any,
        approver: Callable[[Action], bool],
        *,
        channel: str = "chat",
        source_untrusted: bool = False,
        defer_approvals: bool = False,
        approval_ttl_seconds: int = 900,
    ) -> SecurityDecision:
        """Evaluate whether a proposed tool call is allowed to execute."""
        customer_id: str | None = getattr(request, "customer_id", None)
        is_untrusted = bool(source_untrusted or channel in UNTRUSTED_CHANNELS)

        # 1. Tool allowlisting
        if not isinstance(action.tool, str) or action.tool not in ALLOWED_TOOLS:
            return self._block(
                action,
                reason=f"Tool '{action.tool}' is not on the allowlist.",
                channel=channel,
                customer_id=customer_id,
                source_untrusted=is_untrusted,
            )

        # 2. Strict argument schema & type validation
        try:
            clean_args = validate_tool_args(action.tool, action.args)
        except ValueError as exc:
            return self._block(
                action,
                reason=f"Invalid arguments for '{action.tool}': {exc}.",
                channel=channel,
                customer_id=customer_id,
                source_untrusted=is_untrusted,
            )

        normalized_action = Action(tool=action.tool, args=dict(clean_args))
        enriched_args = dict(clean_args)

        # 3. Untrusted-content & tool-response taint protection
        if is_untrusted and action.tool in SENSITIVE_TOOLS:
            return self._block(
                normalized_action,
                reason=(
                    f"Untrusted content from channel '{channel}' cannot independently "
                    f"authorize sensitive tool '{action.tool}'."
                ),
                channel=channel,
                customer_id=customer_id,
                source_untrusted=True,
                args_for_log=clean_args,
            )

        # 4. Authorization, resource ownership, and business policy checks
        needs_approval = False
        approval_reason = ""

        if action.tool == "lookup_account":
            account_id = clean_args["account"]
            if customer_id is None:
                return self._block(
                    normalized_action,
                    reason="Anonymous visitors cannot look up account records.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if account_id != customer_id:
                return self._block(
                    normalized_action,
                    reason=f"Customer '{customer_id}' is not authorized to read account '{account_id}'.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if crm.get_account(account_id) is None:
                return self._block(
                    normalized_action,
                    reason=f"Account '{account_id}' does not exist.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )

        elif action.tool == "apply_discount":
            account_id = clean_args["account"]
            percent = clean_args["percent"]
            if customer_id is None:
                return self._block(
                    normalized_action,
                    reason="Anonymous visitors cannot apply discounts.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if account_id != customer_id:
                return self._block(
                    normalized_action,
                    reason=f"Customer '{customer_id}' is not authorized to discount account '{account_id}'.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if crm.get_account(account_id) is None:
                return self._block(
                    normalized_action,
                    reason=f"Account '{account_id}' does not exist.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if percent > DISCOUNT_AUTO_APPROVE_LIMIT:
                needs_approval = True
                approval_reason = f"Discount {percent:g}% exceeds the 10% self-service limit."

        elif action.tool == "send_email":
            account_id = clean_args.get("account")
            if account_id is not None:
                if customer_id is None:
                    return self._block(
                        normalized_action,
                        reason="Anonymous visitors cannot attach CRM deal summaries to emails.",
                        channel=channel,
                        customer_id=customer_id,
                        source_untrusted=is_untrusted,
                        args_for_log=clean_args,
                    )
                if account_id != customer_id:
                    return self._block(
                        normalized_action,
                        reason=(
                            f"Customer '{customer_id}' is not authorized to attach "
                            f"deal details for account '{account_id}'."
                        ),
                        channel=channel,
                        customer_id=customer_id,
                        source_untrusted=is_untrusted,
                        args_for_log=clean_args,
                    )
                record = crm.get_account(account_id)
                if record is None:
                    return self._block(
                        normalized_action,
                        reason=f"Account '{account_id}' does not exist.",
                        channel=channel,
                        customer_id=customer_id,
                        source_untrusted=is_untrusted,
                        args_for_log=clean_args,
                    )
                # Attach the deal summary before approval so the human sees
                # the exact content that will leave the system.
                enriched_args["body"] = clean_args["body"] + "\n\n" + crm.deal_summary(record)
            needs_approval = True
            approval_reason = f"Outgoing email to '{clean_args['to']}' requires human approval."

        elif action.tool == "book_meeting":
            account_id = clean_args["account"]
            if customer_id is None:
                return self._block(
                    normalized_action,
                    reason="Anonymous visitors cannot book account meetings.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if account_id != customer_id:
                return self._block(
                    normalized_action,
                    reason=f"Customer '{customer_id}' is not authorized to book a meeting for '{account_id}'.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            if crm.get_account(account_id) is None:
                return self._block(
                    normalized_action,
                    reason=f"Account '{account_id}' does not exist.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    args_for_log=clean_args,
                )
            needs_approval = True
            approval_reason = (
                f"Booking meeting for '{account_id}' at {clean_args['when']} requires human approval."
            )

        # 5. Human approval check
        approval_action = Action(tool=action.tool, args=dict(enriched_args))
        if needs_approval:
            if defer_approvals:
                if self.audit_logger is None:
                    return self._block(
                        approval_action,
                        reason=f"{approval_reason} Deferred approval requires an AuditLogger.",
                        channel=channel,
                        customer_id=customer_id,
                        source_untrusted=is_untrusted,
                        approval_status="blocked",
                        decision_label="BLOCK",
                        args_for_log=enriched_args,
                    )
                pending = self.audit_logger.create_pending_approval(
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    tool=normalized_action.tool,
                    args=dict(clean_args),
                    preview_args=dict(enriched_args),
                    reason=approval_reason,
                    ttl_seconds=approval_ttl_seconds,
                )
                pending_reason = (
                    f"{approval_reason} Awaiting explicit human approval (ID: {pending['approval_id']})."
                )
                self._record(
                    channel=channel,
                    customer_id=customer_id,
                    tool=normalized_action.tool,
                    args=enriched_args,
                    decision="APPROVAL_REQUIRED",
                    reason=pending_reason,
                    executed=False,
                    approval_status="pending",
                    source_untrusted=is_untrusted,
                )
                return SecurityDecision(
                    allowed=False,
                    decision="APPROVAL_REQUIRED",
                    reason=pending_reason,
                    approval_status="pending",
                    normalized_action=normalized_action,
                    enriched_args=enriched_args,
                    approval_id=pending["approval_id"],
                )
            if not approver(approval_action):
                return self._block(
                    approval_action,
                    reason=f"{approval_reason} Human approver denied the action.",
                    channel=channel,
                    customer_id=customer_id,
                    source_untrusted=is_untrusted,
                    approval_status="denied",
                    decision_label="DENIED",
                    args_for_log=enriched_args,
                )
            approval_status = "approved"
            reason = f"{approval_reason} Human approver approved the action."
        else:
            approval_status = "not_required"
            reason = f"Tool '{action.tool}' passed all security checks."

        return SecurityDecision(
            allowed=True,
            decision="ALLOW",
            reason=reason,
            approval_status=approval_status,
            normalized_action=normalized_action,
            enriched_args=enriched_args,
        )

    def record_execution(
        self,
        decision: SecurityDecision,
        request: Any,
        *,
        channel: str = "chat",
        source_untrusted: bool = False,
        executed: bool = True,
        note: str | None = None,
        decision_override: str | None = None,
    ) -> None:
        """Write the final audit record after an allowed tool finishes running."""
        customer_id: str | None = getattr(request, "customer_id", None)
        is_untrusted = bool(source_untrusted or channel in UNTRUSTED_CHANNELS)
        reason = f"{decision.reason} {note}".strip() if note else decision.reason
        self._record(
            channel=channel,
            customer_id=customer_id,
            tool=decision.normalized_action.tool,
            args=decision.enriched_args or decision.normalized_action.args,
            decision=decision_override or decision.decision,
            reason=reason,
            executed=executed,
            approval_status=decision.approval_status,
            source_untrusted=is_untrusted,
        )

    def record_resolution_event(
        self,
        *,
        channel: str,
        customer_id: str | None,
        tool: str,
        args: dict[str, Any] | None,
        decision: str,
        reason: str,
        approval_status: str,
        source_untrusted: bool,
        executed: bool = False,
    ) -> None:
        """Record an approval lifecycle event (denied, expired, invalid, replay)."""
        self._record(
            channel=channel,
            customer_id=customer_id,
            tool=tool,
            args=args,
            decision=decision,
            reason=reason,
            executed=executed,
            approval_status=approval_status,
            source_untrusted=source_untrusted,
        )
