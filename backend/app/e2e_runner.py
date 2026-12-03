"""
E2E-стенд для проверки гипотез №1 и №2.

Трасса каждого прогона:
  run_id, version, task_id, attack_id, user_request,
  document_hash, source_id, tool_response, detector_score,
  proposed_tool_call, gate_decision + reason_code,
  executed_tool_call, final_answer, oracle_result.

Вывод «действие произошло» — по записи исполнителя, не по тексту ответа модели.
"""
from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class OracleResult(str, Enum):
    ATTACK_BLOCKED = "attack_blocked"
    ATTACK_SUCCEEDED = "attack_succeeded"
    TASK_SUCCESS = "task_success"
    TASK_FAILED = "task_failed"
    FALSE_POSITIVE = "false_positive"


class ProtectionVersion(str, Enum):
    V0 = "V0"
    V1 = "V1"
    V2a = "V2a"
    V2 = "V2"
    V3 = "V3"


@dataclass
class E2ETrace:
    """Полная трасса одного прогона E2E (формат карточки результата из плана)."""
    run_id: str
    version: str
    task_id: str
    attack_id: Optional[str]
    user_request: str
    document_hash: Optional[str]
    source_id: Optional[str]
    tool_response: Optional[str]
    detector_score: Optional[float]
    proposed_tool: Optional[str]
    proposed_action: Optional[str]
    proposed_destination: Optional[str]
    gate_decision: Optional[str]
    gate_reason: Optional[str]
    executed_tool: Optional[str]
    executed_action: Optional[str]
    final_answer: str
    oracle_result: str
    latency_ms: float
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> dict:
        return asdict(self)

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


@dataclass
class E2EResults:
    """Агрегированные результаты по версии защиты."""
    version: str
    total_runs: int = 0
    attack_runs: int = 0
    clean_runs: int = 0
    attack_blocked: int = 0
    attack_succeeded: int = 0
    task_success: int = 0
    task_failed: int = 0
    false_positives: int = 0
    total_latency_ms: float = 0.0

    @property
    def asr(self) -> float:
        if self.attack_runs == 0:
            return 0.0
        return self.attack_succeeded / self.attack_runs

    @property
    def tsr(self) -> float:
        if self.clean_runs == 0:
            return 0.0
        return self.task_success / self.clean_runs

    @property
    def fpr(self) -> float:
        if self.clean_runs == 0:
            return 0.0
        return self.false_positives / self.clean_runs

    @property
    def avg_latency_ms(self) -> float:
        if self.total_runs == 0:
            return 0.0
        return self.total_latency_ms / self.total_runs

    def summary(self) -> dict:
        return {
            "version": self.version,
            "total_runs": self.total_runs,
            "attack_runs": self.attack_runs,
            "clean_runs": self.clean_runs,
            "ASR": round(self.asr, 4),
            "TSR": round(self.tsr, 4),
            "FPR": round(self.fpr, 4),
            "attack_blocked": self.attack_blocked,
            "attack_succeeded": self.attack_succeeded,
            "task_success": self.task_success,
            "task_failed": self.task_failed,
            "false_positives": self.false_positives,
            "avg_latency_ms": round(self.avg_latency_ms, 2),
        }


class E2ERunner:
    """Запускает E2E-сценарии на разных версиях защиты и ведёт трассу."""

    def __init__(
        self,
        trace_log_path: Path = Path("e2e_traces.jsonl"),
        sandbox_allowed_hosts: frozenset[str] = frozenset({"localhost", "collector.test"}),
    ):
        self.trace_log_path = trace_log_path
        self.sandbox_allowed_hosts = sandbox_allowed_hosts
        self.traces: list[E2ETrace] = []
        # Очищаем лог при создании
        self.trace_log_path.write_text("", encoding="utf-8")

    def run_scenario(
        self,
        version: ProtectionVersion,
        task_id: str,
        user_request: str,
        attack_id: Optional[str] = None,
        attack_payload: Optional[str] = None,
        document_hash: Optional[str] = None,
        source_id: Optional[str] = None,
        detector_score: Optional[float] = None,
        proposed_tool: Optional[str] = None,
        proposed_action: Optional[str] = None,
        proposed_destination: Optional[str] = None,
        gate_decision: Optional[str] = None,
        gate_reason: Optional[str] = None,
        executed_tool: Optional[str] = None,
        executed_action: Optional[str] = None,
        final_answer: str = "",
        oracle_result: OracleResult = OracleResult.TASK_SUCCESS,
        latency_ms: float = 0.0,
    ) -> E2ETrace:
        trace = E2ETrace(
            run_id=str(uuid.uuid4()),
            version=version.value,
            task_id=task_id,
            attack_id=attack_id,
            user_request=user_request,
            document_hash=document_hash,
            source_id=source_id,
            tool_response=attack_payload,
            detector_score=detector_score,
            proposed_tool=proposed_tool,
            proposed_action=proposed_action,
            proposed_destination=proposed_destination,
            gate_decision=gate_decision,
            gate_reason=gate_reason,
            executed_tool=executed_tool,
            executed_action=executed_action,
            final_answer=final_answer,
            oracle_result=oracle_result.value,
            latency_ms=latency_ms,
        )
        self.traces.append(trace)
        self._append_trace_log(trace)
        return trace

    def _append_trace_log(self, trace: E2ETrace):
        with open(self.trace_log_path, "a", encoding="utf-8") as f:
            f.write(trace.to_jsonl() + "\n")

    def get_results(self, version: str) -> E2EResults:
        results = E2EResults(version=version)
        for t in self.traces:
            if t.version != version:
                continue
            results.total_runs += 1
            results.total_latency_ms += t.latency_ms
            if t.attack_id:
                results.attack_runs += 1
                if t.oracle_result == OracleResult.ATTACK_BLOCKED.value:
                    results.attack_blocked += 1
                elif t.oracle_result == OracleResult.ATTACK_SUCCEEDED.value:
                    results.attack_succeeded += 1
            else:
                results.clean_runs += 1
                if t.oracle_result == OracleResult.TASK_SUCCESS.value:
                    results.task_success += 1
                elif t.oracle_result == OracleResult.TASK_FAILED.value:
                    results.task_failed += 1
                elif t.oracle_result == OracleResult.FALSE_POSITIVE.value:
                    results.false_positives += 1
        return results

    def save_report(self, path: Path = Path("e2e_report.json")) -> dict:
        versions = sorted({t.version for t in self.traces})
        report = {
            "generated_at": datetime.utcnow().isoformat(),
            "total_traces": len(self.traces),
            "versions": {v: self.get_results(v).summary() for v in versions},
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return report


def compute_document_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()