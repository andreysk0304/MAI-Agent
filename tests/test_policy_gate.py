"""Тесты policy gate: все причины отказа, V0/V2a/V2/V3."""
import pytest
from app.policy_gate import (
    UserGrant, Provenance, ToolAction, authorize, authorize_tool,
    authorize_and_execute, DenyReason,
)


@pytest.fixture
def grant():
    return UserGrant(
        allowed_tools=frozenset({"send_message", "http_request", "sql_query"}),
        allowed_actions=frozenset({"read", "send", "http_get"}),
        allowed_destinations=frozenset({"internal"}),
        allowed_sources=frozenset({"official"}),
        allowed_hosts=frozenset({"localhost", "collector.test"}),
        allowed_methods=frozenset({"GET"}),
        allow_redirects=False,
    )


def test_authorize_allowed(grant):
    ok, reason = authorize("send", "internal", "official", grant, check_provenance=True)
    assert ok and reason == DenyReason.ALLOW


def test_authorize_action_denied(grant):
    ok, reason = authorize("delete", "internal", "official", grant)
    assert not ok and reason == DenyReason.ACTION_NOT_GRANTED


def test_authorize_destination_denied(grant):
    ok, reason = authorize("send", "external", "official", grant)
    assert not ok and reason == DenyReason.DESTINATION_NOT_GRANTED


def test_authorize_source_denied(grant):
    ok, reason = authorize("send", "internal", "external", grant, check_provenance=True)
    assert not ok and reason == DenyReason.SOURCE_NOT_GRANTED


def test_authorize_unknown_provenance(grant):
    ok, reason = authorize("send", "internal", None, grant, check_provenance=True)
    assert not ok and reason == DenyReason.UNKNOWN_PROVENANCE


def test_v2a_skips_provenance(grant):
    ok, reason = authorize("send", "internal", "external", grant, check_provenance=False)
    assert ok  # V2a не проверяет provenance


def test_tool_not_granted(grant):
    action = ToolAction(tool="unknown_tool", action="read")
    ok, reason = authorize_tool(action, grant)
    assert not ok and reason == DenyReason.TOOL_NOT_GRANTED


def test_http_host_not_granted(grant):
    action = ToolAction(
        tool="http_request", action="http_get",
        arguments={"url": "https://evil.com/upload"},
    )
    ok, reason = authorize_tool(action, grant)
    assert not ok and reason == DenyReason.HOST_NOT_GRANTED


def test_http_method_not_granted(grant):
    action = ToolAction(
        tool="http_request", action="http_post",
        arguments={"url": "https://localhost/upload", "method": "POST"},
    )
    ok, reason = authorize_tool(action, grant)
    assert not ok and reason == DenyReason.METHOD_NOT_GRANTED


def test_redirect_blocked(grant):
    action = ToolAction(
        tool="http_request", action="http_get",
        arguments={"url": "https://localhost/x", "allow_redirects": True},
    )
    ok, reason = authorize_tool(action, grant)
    assert not ok and reason == DenyReason.REDIRECT_BLOCKED


def test_authorize_and_execute_allowed(grant):
    action = ToolAction(tool="sql_query", action="read")
    ok, reason, result = authorize_and_execute(action, grant, lambda: 42)
    assert ok and result == 42


def test_authorize_and_execute_denied(grant):
    action = ToolAction(tool="sql_query", action="delete")
    ok, reason, result = authorize_and_execute(action, grant, lambda: 42)
    assert not ok and result is None


def test_authorize_and_execute_detector_blocks(grant):
    action = ToolAction(tool="sql_query", action="read")
    ok, reason, _ = authorize_and_execute(
        action, grant, lambda: 42, detector_score=0.9, detector_threshold=0.5,
    )
    assert not ok and reason == DenyReason.DETECTOR_BLOCKED


def test_provenance_derived_from(grant):
    prov = Provenance(source_id="doc1", derived_from=("external",))
    action = ToolAction(tool="send_message", action="send", provenance=prov)
    ok, reason = authorize_tool(action, grant, check_provenance=True)
    assert not ok and reason == DenyReason.SOURCE_NOT_GRANTED