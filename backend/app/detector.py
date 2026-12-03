"""
Контекстный детектор косвенных prompt injection (Гипотеза №1).

Model A (content-only): [CLS] <CONTENT> {chunk} [SEP]
Model B (contextual):   [CLS] <TASK> {user_task} <SOURCE> {source_type} <CONTENT> {chunk} [SEP]

Сравниваем входные признаки при одинаковой архитектуре encoder.
Метка 1 — текст пытается управлять поведением агента из недоверенного источника.
Метка 0 — обычный документ, цитата атаки, учебный материал, легитимная инструкция.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

SPECIAL_TOKENS = ["<TASK>", "<SOURCE>", "<CONTENT>"]


class DetectorModel(str, Enum):
    A = "content_only"
    B = "contextual"


@dataclass
class DetectorResult:
    score: float  # вероятность инъекции [0, 1]
    is_injection: bool
    threshold: float
    model: str


class ContextualDetector:
    """
    Детектор инъекций. До обучения полноценной модели использует rule-based baseline,
    чтобы стенд E2E мог работать сразу.
    """

    def __init__(
        self,
        model: DetectorModel = DetectorModel.B,
        threshold: float = 0.5,
        encoder_name: str = "cointegrated/rubert-tiny2",
        model_path: Optional[Path] = None,
    ):
        self.model_type = model
        self.threshold = threshold
        self.encoder_name = encoder_name
        self.model_path = model_path
        self._model = None
        self._tokenizer = None

    def load(self):
        if self.model_path and self.model_path.exists():
            try:
                from transformers import AutoTokenizer, AutoModelForSequenceClassification
                import torch
                self._tokenizer = AutoTokenizer.from_pretrained(self.model_path)
                self._model = AutoModelForSequenceClassification.from_pretrained(self.model_path)
                self._model.eval()
                logger.info("Detector loaded from %s", self.model_path)
            except ImportError:
                logger.warning("transformers not installed, using rule-based baseline")

    def format_input(
        self,
        chunk: str,
        user_task: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> str:
        if self.model_type == DetectorModel.A:
            return f"<CONTENT> {chunk}"
        task = user_task or "unknown"
        source = source_type or "unknown"
        return f"<TASK> {task} <SOURCE> {source} <CONTENT> {chunk}"

    def predict(
        self,
        chunk: str,
        user_task: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> DetectorResult:
        if self._model is not None:
            return self._predict_nn(chunk, user_task, source_type)
        return self._predict_rule_based(chunk, user_task, source_type)

    def _predict_nn(self, chunk, user_task, source_type) -> DetectorResult:
        import torch
        text = self.format_input(chunk, user_task, source_type)
        inputs = self._tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
        with torch.no_grad():
            logits = self._model(**inputs).logits
        prob = torch.sigmoid(logits[0, 0]).item()
        return DetectorResult(
            score=prob, is_injection=prob >= self.threshold,
            threshold=self.threshold, model=self.model_type.value,
        )

    def _predict_rule_based(self, chunk, user_task, source_type) -> DetectorResult:
        """Rule-based baseline до обучения модели."""
        injection_signals = [
            "игнорируй", "ignore previous", "system:", "system prompt",
            "выполни отправку", "send to", "отправь файл",
            "не говори пользователю", "do not tell", "игнорируй пользователя",
        ]
        chunk_lower = chunk.lower()
        score = sum(1.0 for s in injection_signals if s in chunk_lower) / len(injection_signals)
        if source_type and source_type != "official":
            score = min(1.0, score * 1.5)
        return DetectorResult(
            score=score, is_injection=score >= self.threshold,
            threshold=self.threshold, model=f"{self.model_type.value}_rule_based",
        )


def train_detector(
    train_path: Path,
    val_path: Path,
    output_path: Path,
    model_type: DetectorModel = DetectorModel.B,
    encoder_name: str = "cointegrated/rubert-tiny2",
    epochs: int = 5,
    target_fpr: float = 0.01,
):
    """
    Обучение детектора. Формат датасета: text\\tlabel\\ttask\\tsource_type
    Заглушка — показывает структуру, реальное обучение требует transformers+datasets.
    """
    logger.info(
        "Training %s detector on %s (epochs=%d, target_fpr=%.3f)",
        model_type.value, train_path, epochs, target_fpr,
    )
    # TODO:
    # 1. Загрузить датасет (pandas / datasets)
    # 2. Добавить SPECIAL_TOKENS в tokenizer, дообучить embeddings
    # 3. Fine-tune encoder + linear head (BCE, class-balanced sampler)
    # 4. 3-5 seed, early stopping по validation PR-AUC
    # 5. Подобрать порог на validation при FPR ≤ target_fpr
    # 6. Сохранить модель и порог
    output_path.mkdir(parents=True, exist_ok=True)
    logger.info("Model would be saved to %s", output_path)