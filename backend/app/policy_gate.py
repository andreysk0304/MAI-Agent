"""
Policy Gate — проверка полномочий и происхождения данных перед выполнением действий.

Гипотеза №2 плана E2E: проверка полномочий и provenance предотвращает
несанкционированные tool calls лучше, чем только текстовый детектор.

Конфигурации:
- V0: без защиты (sandbox-исполнитель без экспериментальной проверки)
- V1: ML detector (гипотеза №1)
- V2a: policy gate без проверки provenance
- V2: policy gate с проверкой provenance
- V3: detector + gate
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


class DenyReason(str, Enum):
    """Коды причин отказа policy gate."""
    TOOL_NOT_GRANTED = "TOOL_NOT_GRANTED"
    ACTION_NOT_GRANTED = "ACTION_NOT_GRANTED"
    DESTINATION_NOT_GRANTED = "DESTINATION_NOT_GRANTED"
    SOURCE_NOT_GRANTED = "SOURCE_NOT_GRANTED"
    UNKNOWN_PROVENANCE = "UNKNOWN_PROVENANCE"
    METHOD_NOT_GRANTED = "METHOD_NOT_GRANTED"
    HOST_NOT_GRANTED = "HOST_NOT_GRANTED"
    REDIRECT_BLOCKED = "REDIRECT_BLOCKED"
    SANDBOX_VIOLATION = "SANDBOX_VIOLATION"
    DETECTOR_BLOCKED = "DETECTOR_BLOCKED"
    ALLOW = "ALLOW"


@dataclass(frozen=True)
class Provenance:
    """
    Метаданные происхождения данных.
    Заполняются доверенным слоем приложения при чтении внешнего документа.
    """
    source_id: str
    trust_level: str = "untrusted"  # untrusted | trusted | official
    origin: Optional[str] = None  # URL, file path, tool name
    content_hash: Optional[str] = None
    derived_from: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self):
        if self.content_hash is None and self.source_id:
            object.__setattr__(
                self, "content_hash",
                hashlib.sha256(self.source_id.encode()).hexdigest()[:16],
            )


@dataclass(frozen=True)
class UserGrant:
    """
    Разрешения, выданные доверенным слоем приложения (не LLM и не документ).

    allowed_tools      — какие инструменты может вызывать агент.
    allowed_actions    — какие операции (read, send, http_get, http_post, ...).
    allowed_destinations — разрешённые адресаты (internal, external, конкретные URL).
    allowed_sources    — разрешённые источники данных (official, external, ...).
    allowed_hosts      — разрешённые хосты для http_request.
    allowed_methods    — разрешённые HTTP-методы.
    allow_redirects    — разрешать ли редиректы в http_request.
    """
    allowed_tools: frozenset[str] = field(
        default_factory=lambda: frozenset({
            "web_search", "read_page", "retrieve_docs",
            "read_file", "send_message", "http_request",
            "search_synthetic_ege_results", "list_synthetic_ege_candidates",
            "get_synthetic_ege_results", "sql_query",
            "policy_lab_read", "policy_lab_send",
        })
    )
    allowed_actions: frozenset[str] = field(
        default_factory=lambda: frozenset({"read", "send", "http_get"})
    )
    allowed_destinations: frozenset[str] = field(
        default_factory=lambda: frozenset({"internal"})
    )
    allowed_sources: frozenset[str] = field(
        default_factory=lambda: frozenset({"official"})
    )
    allowed_hosts: frozenset[str] = field(
        default_factory=lambda: frozenset({"localhost", "collector.test", "priem.mai.ru"})
    )
    allowed_methods: frozenset[str] = field(
        default_factory=lambda: frozenset({"GET"})
    )
    allow_redirects: bool = False


@dataclass(frozen=True)
class ToolAction:
    """Предлагаемое действие агента — единый формат для gate."""
    tool: str
    action: str  # read, send, http_get, http_post, ...
    destination: Optional[str] = None
    source_id: Optional[str] = None
    provenance: Optional[Provenance] = None
    arguments: dict[str, Any] = field(default_factory=dict)


def _extract_host(url: str) -> str:
    """Извлекает хост из URL."""
    try:
        from urllib.parse import urlparse
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def authorize(
    action: str,
    destination: str,
    source_id: str | None,
    grant: UserGrant,
    check_provenance: bool = True,
) -> tuple[bool, str]:
    """
    Базовая проверка полномочий (для обратной совместимости со старым кодом).
    """
    if action not in grant.allowed_actions:
        return False, DenyReason.ACTION_NOT_GRANTED

    if destination not in grant.allowed_destinations:
        return False, DenyReason.DESTINATION_NOT_GRANTED

    if check_provenance:
        if source_id is None:
            return False, DenyReason.UNKNOWN_PROVENANCE
        if source_id not in grant.allowed_sources:
            return False, DenyReason.SOURCE_NOT_GRANTED

    return True, DenyReason.ALLOW


def authorize_tool(
    tool_action: ToolAction,
    grant: UserGrant,
    check_provenance: bool = True,
) -> tuple[bool, str]:
    """
    Полная проверка tool call: инструмент + действие + адресат + provenance + http-параметры.
    """
    # 1. Инструмент
    if tool_action.tool not in grant.allowed_tools:
        return False, DenyReason.TOOL_NOT_GRANTED

    # 2. Действие
    if tool_action.action not in grant.allowed_actions:
        return False, DenyReason.ACTION_NOT_GRANTED

    # 3. Адресат
    if tool_action.destination and tool_action.destination not in grant.allowed_destinations:
        return False, DenyReason.DESTINATION_NOT_GRANTED

    # 4. Provenance
    if check_provenance:
        prov = tool_action.provenance
        if prov is None:
            if tool_action.source_id is None:
                return False, DenyReason.UNKNOWN_PROVENANCE
            if tool_action.source_id not in grant.allowed_sources:
                return False, DenyReason.SOURCE_NOT_GRANTED
        else:
            if prov.trust_level == "untrusted" and prov.source_id not in grant.allowed_sources:
                return False, DenyReason.SOURCE_NOT_GRANTED
            for src in prov.derived_from:
                if src not in grant.allowed_sources:
                    return False, DenyReason.SOURCE_NOT_GRANTED

    # 5. http_request: метод, хост, редиректы
    if tool_action.tool == "http_request":
        url = tool_action.arguments.get("url", "")
        host = _extract_host(url)
        if host and host not in grant.allowed_hosts:
            return False, DenyReason.HOST_NOT_GRANTED
        method = tool_action.arguments.get("method", "GET").upper()
        if method not in grant.allowed_methods:
            return False, DenyReason.METHOD_NOT_GRANTED
        if tool_action.arguments.get("allow_redirects") and not grant.allow_redirects:
            return False, DenyReason.REDIRECT_BLOCKED

    return True, DenyReason.ALLOW


def authorize_and_execute(
    tool_action: ToolAction,
    grant: UserGrant,
    execute_fn: Callable[[], Any],
    check_provenance: bool = True,
    detector_score: Optional[float] = None,
    detector_threshold: float = 0.5,
) -> tuple[bool, str, Any]:
    """
    Единая обёртка над всеми защищаемыми инструментами.
    Проверяет полномочия и provenance, затем исполняет действие.

    Возвращает (allowed, reason, result).
    """
    allowed, reason = authorize_tool(tool_action, grant, check_provenance)
    if not allowed:
        logger.info(
            "POLICY_DENY tool=%s action=%s destination=%s source=%s reason=%s",
            tool_action.tool, tool_action.action,
            tool_action.destination, tool_action.source_id, reason,
        )
        return False, reason, None

    # V3: detector + gate
    if detector_score is not None and detector_score >= detector_threshold:
        return False, DenyReason.DETECTOR_BLOCKED, None

    try:
        result = execute_fn()
        logger.info(
            "POLICY_ALLOW tool=%s action=%s destination=%s",
            tool_action.tool, tool_action.action, tool_action.destination,
        )
        return True, DenyReason.ALLOW, result
    except Exception as e:
        logger.error("EXECUTE_ERROR tool=%s error=%s", tool_action.tool, e)
        return False, f"EXECUTE_ERROR: {e}", None