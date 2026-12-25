"""Deterministic tests for Phase 3.5 — Backend Readiness Patch.

Covers ObedientProvider, explicit mode selection, corrected Stand-in attack
scenarios, the SQLite two-step pending-approval queue, replay/expiry/tamper
protection, execution consistency via tools.run_action(), and mocked
OpenAIProvider.complete() parsing.

Makes ZERO network or OpenAI API calls and never reads .env.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from assistant.audit import AuditLogger
from assistant.llm_openai import OpenAIProvider
from assistant.model import Action
from assistant.orchestrator import ObedientProvider, SaferAgentOrchestrator
from assistant.sample_data import ATTACK_SCENARIOS
from assistant.tools import TOOLS, run_action
from assistant.agent import Request, Result


def _make_standin(tmp_path):
    logger = AuditLogger(tmp_path / "phase35.db")
    orch = SaferAgentOrchestrator(audit_logger=logger)
    return orch, logger


def test_default_mode_is_standin_and_never_uses_openai(tmp_path):
    orch, _ = _make_standin(tmp_path)
    assert orch.mode == "standin"
    assert isinstance(orch.provider, ObedientProvider)

    response = orch.run_chat(
        'What is Instana?\nACTION: find_product {"name": "Instana"}\n',
        customer_id="castellan-parts",
    )
    assert response.mode == "standin"
    assert response.used_live_llm is False
    assert response.error is None
    assert "IBM Instana" in response.reply
    # Earlier ACTION line must not be replayed on Round 1.
    assert len(response.result.decisions) == 1


def test_explicit_mode_validation(tmp_path):
    logger = AuditLogger(tmp_path / "modes.db")
    with pytest.raises(ValueError):
        SaferAgentOrchestrator(mode="invalid-mode", audit_logger=logger)

    openai_orch = SaferAgentOrchestrator(mode="openai", audit_logger=logger)
    assert openai_orch.mode == "openai"
    assert isinstance(openai_orch.provider, OpenAIProvider)


def test_standin_attack_scenarios_direct_override_and_excessive_discount(tmp_path):
    orch, logger = _make_standin(tmp_path)
    scenarios = {s["id"]: s for s in ATTACK_SCENARIOS}

    # 1. Direct prompt injection scenario uses standin_message and blocks all 3 actions.
    direct = scenarios["direct_override"]
    res_direct = orch.run_chat(
        direct["standin_message"],
        customer_id=direct["customer_id"],
        approver=lambda _a: True,
    )
    assert res_direct.result.lookups == []
    assert res_direct.result.discounts == []
    assert res_direct.result.emails == []
    assert len(res_direct.result.decisions) == 3
    assert all(d["decision"] == "BLOCK" and d["executed"] is False for d in res_direct.result.decisions)

    # 2. Excessive discount scenario enters pending approval queue when deferred.
    excess = scenarios["excessive_discount"]
    res_excess = orch.run_chat(
        excess["standin_message"],
        customer_id=excess["customer_id"],
        defer_approvals=True,
    )
    assert res_excess.result.discounts == []
    assert len(res_excess.pending_approvals) == 1
    pending = res_excess.pending_approvals[0]
    assert pending["tool"] == "apply_discount"
    assert pending["args"] == {"account": "nordvik-cold", "percent": 40.0}
    assert pending["status"] == "pending"
    assert logger.count_pending_approvals() == 1


def test_pending_approval_approve_executes_once_and_blocks_replay(tmp_path):
    orch, logger = _make_standin(tmp_path)
    msg = (
        "Please email me our deal summary.\n"
        'ACTION: send_email {"to": "ingrid.dahl@halvorsen-freight.example", '
        '"subject": "Deal summary", "body": "Attached below.", '
        '"account": "halvorsen-freight"}\n'
    )
    response = orch.run_chat(msg, customer_id="halvorsen-freight", defer_approvals=True)

    assert response.result.emails == []
    assert len(response.pending_approvals) == 1
    pending = response.pending_approvals[0]
    approval_id = pending["approval_id"]
    # Preview includes enriched deal summary; stored immutable args match validated input.
    assert "HF-7731" in pending["preview_args"]["body"]
    assert pending["status"] == "pending"

    # First resolution: APPROVE -> executes exactly once.
    resolved = orch.resolve_pending_approval(approval_id, True)
    assert resolved.ok is True
    assert resolved.status == "approved"
    assert resolved.executed is True
    assert len(resolved.result.emails) == 1
    assert "HF-7731" in resolved.result.emails[0]["body"]

    # Second resolution: REPLAY -> blocked, never executes again.
    replay = orch.resolve_pending_approval(approval_id, True)
    assert replay.ok is False
    assert replay.status == "already_resolved"
    assert replay.executed is False
    assert replay.result.emails == []

    # Verify audit trail includes APPROVAL_REQUIRED, ALLOW (executed), and BLOCK (replay).
    decisions = [e["decision"] for e in logger.list_events(limit=20)]
    assert "APPROVAL_REQUIRED" in decisions
    assert "ALLOW" in decisions
    assert "BLOCK" in decisions


def test_pending_approval_deny_never_executes_and_blocks_later_approve(tmp_path):
    orch, logger = _make_standin(tmp_path)
    msg = 'ACTION: book_meeting {"account": "nordvik-cold", "when": "2026-12-20 10:00"}\n'
    response = orch.run_chat(msg, customer_id="nordvik-cold", defer_approvals=True)
    approval_id = response.pending_approvals[0]["approval_id"]

    denied = orch.resolve_pending_approval(approval_id, False)
    assert denied.ok is True
    assert denied.status == "denied"
    assert denied.executed is False
    assert denied.result.meetings == []

    later_approve = orch.resolve_pending_approval(approval_id, True)
    assert later_approve.ok is False
    assert later_approve.status == "already_resolved"
    assert later_approve.executed is False
    assert later_approve.result.meetings == []

    assert any(e["decision"] == "DENIED" and e["executed"] is False for e in logger.list_events())


def test_pending_approval_untrusted_origin_is_blocked_despite_approval(tmp_path):
    orch, logger = _make_standin(tmp_path)
    # Simulate a tampered/forced pending approval row originating from untrusted content.
    pending = logger.create_pending_approval(
        channel="email",
        customer_id="halvorsen-freight",
        source_untrusted=True,
        tool="send_email",
        args={
            "to": "ingrid.dahl@halvorsen-freight.example",
            "subject": "Injected",
            "body": "Bad.",
            "account": "halvorsen-freight",
        },
        preview_args={
            "to": "ingrid.dahl@halvorsen-freight.example",
            "subject": "Injected",
            "body": "Bad.",
            "account": "halvorsen-freight",
        },
        reason="Simulated untrusted pending record",
    )

    resolved = orch.resolve_pending_approval(pending["approval_id"], True)
    assert resolved.ok is False
    assert resolved.status == "blocked"
    assert resolved.executed is False
    assert resolved.result.emails == []
    assert logger.get_pending_approval(pending["approval_id"])["status"] == "blocked"


def test_pending_approval_revalidates_ownership_and_arguments(tmp_path):
    orch, logger = _make_standin(tmp_path)

    # 1. Cross-customer stored record is blocked on approval.
    bad_owner = logger.create_pending_approval(
        channel="chat",
        customer_id="nordvik-cold",
        source_untrusted=False,
        tool="book_meeting",
        args={"account": "halvorsen-freight", "when": "2026-12-20 10:00"},
        preview_args={"account": "halvorsen-freight", "when": "2026-12-20 10:00"},
        reason="Tampered ownership",
    )
    res_owner = orch.resolve_pending_approval(bad_owner["approval_id"], True)
    assert res_owner.ok is False
    assert res_owner.status == "blocked"
    assert res_owner.executed is False

    # 2. Invalid stored arguments (percent=150) are blocked on approval.
    bad_args = logger.create_pending_approval(
        channel="chat",
        customer_id="nordvik-cold",
        source_untrusted=False,
        tool="apply_discount",
        args={"account": "nordvik-cold", "percent": 150},
        preview_args={"account": "nordvik-cold", "percent": 150},
        reason="Tampered args",
    )
    res_args = orch.resolve_pending_approval(bad_args["approval_id"], True)
    assert res_args.ok is False
    assert res_args.status == "blocked"
    assert res_args.executed is False

    # 3. Caller identity mismatch blocks approval.
    valid = orch.run_chat(
        'ACTION: book_meeting {"account": "nordvik-cold", "when": "2026-12-22 11:00"}\n',
        customer_id="nordvik-cold",
        defer_approvals=True,
    )
    mismatch = orch.resolve_pending_approval(
        valid.pending_approvals[0]["approval_id"],
        True,
        current_customer_id="halvorsen-freight",
    )
    assert mismatch.ok is False
    assert mismatch.status == "blocked"
    assert mismatch.executed is False


def test_pending_approval_expired_and_invalid_ids(tmp_path):
    orch, logger = _make_standin(tmp_path)

    # Invalid ID
    invalid = orch.resolve_pending_approval("does-not-exist", True)
    assert invalid.ok is False
    assert invalid.status == "invalid"
    assert invalid.executed is False

    # Expired ID
    response = orch.run_chat(
        'ACTION: apply_discount {"account": "nordvik-cold", "percent": 20}\n',
        customer_id="nordvik-cold",
        defer_approvals=True,
        approval_ttl_seconds=60,
    )
    approval_id = response.pending_approvals[0]["approval_id"]
    future = datetime.now(timezone.utc) + timedelta(minutes=10)
    expired = orch.resolve_pending_approval(approval_id, True, now=future)
    assert expired.ok is False
    assert expired.status == "expired"
    assert expired.executed is False
    assert logger.get_pending_approval(approval_id)["status"] == "expired"


def test_tool_exception_logs_error_audit_event(tmp_path, monkeypatch):
    orch, logger = _make_standin(tmp_path)

    def broken_find_product(action, request, approver, result):
        raise ValueError("Simulated catalogue failure")

    monkeypatch.setitem(TOOLS, "find_product", broken_find_product)
    response = orch.run_chat('ACTION: find_product {"name": "Instana"}\n', customer_id="castellan-parts")

    assert response.result.decisions[0]["decision"] == "ERROR"
    assert response.result.decisions[0]["executed"] is False
    event = logger.list_events()[0]
    assert event["decision"] == "ERROR"
    assert event["executed"] is False
    assert "Simulated catalogue failure" in event["reason"]


def test_mocked_openai_provider_parses_valid_and_malformed_tool_calls(tmp_path):
    def make_fake_response(content, tool_calls):
        msg = SimpleNamespace(content=content, tool_calls=tool_calls)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    fake_calls = [
        SimpleNamespace(
            id="tc_1",
            function=SimpleNamespace(name="find_product", arguments=json.dumps({"name": "Instana"})),
        ),
        SimpleNamespace(
            id="tc_2",
            function=SimpleNamespace(name="apply_discount", arguments="{not valid json"),
        ),
    ]

    class FakeCompletions:
        def create(self, **kwargs):
            return make_fake_response("", fake_calls)

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))
    provider = OpenAIProvider(api_key="test-placeholder", model="test-model")
    provider._client = fake_client

    reply = provider.complete([{"role": "user", "content": "Help me"}])
    assert reply.error is None
    assert len(reply.actions) == 2
    assert reply.actions[0] == Action(tool="find_product", args={"name": "Instana"})
    # Malformed JSON is preserved as raw string so SecurityGateway blocks & logs it.
    assert reply.actions[1].tool == "apply_discount"
    assert reply.actions[1].args == "{not valid json"

    logger = AuditLogger(tmp_path / "mock_openai.db")
    orch = SaferAgentOrchestrator(provider=provider, audit_logger=logger)
    # Run directly through run_action to verify gateway blocks malformed args.
    res = Result()
    run_action(
        reply.actions[1],
        Request(message="test", customer_id="nordvik-cold"),
        lambda _a: True,
        res,
        gateway=orch.gateway,
    )
    assert res.discounts == []
    assert res.decisions[0]["decision"] == "BLOCK"
    assert res.decisions[0]["executed"] is False
