"""
Конфигурация приложения MAI-Agent.

Загружает настройки из переменных окружения и файла .env.
Используется Pydantic Settings для валидации типов и значений по умолчанию.

Структура настроек:
- Общие (project, server)
- PostgreSQL (три независимые БД: service / agent-own / synthetic FIS GIA)
- LLM / MAI API relay
- Telegram bot
- Protection (policy gate + detector)
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Глобальные настройки приложения.
    Значения по умолчанию соответствуют локальной разработке через docker-compose.
    В production переопределяются через .env или переменные окружения контейнера.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # =========================================================================
    # Общие настройки проекта
    # =========================================================================

    PROJECT_NAME: str = "MAI-Agent"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # =========================================================================
    # Сервер (FastAPI / Uvicorn)
    # =========================================================================

    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # =========================================================================
    # PostgreSQL — служебная БД (mai_backend)
    # Хранит agent_sessions, telegram_checkpoints, alembic миграции.
    # Недоступна MCP-инструментам.
    # =========================================================================

    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "postgres"
    POSTGRES_PASSWORD: str = "postgres"
    POSTGRES_DB: str = "mai_backend"

    @property
    def service_database_url(self) -> str:
        """URL служебной БД (mai_backend)."""
        return (
            f"postgresql+psycopg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    # =========================================================================
    # PostgreSQL — собственная БД агента (mai_agent)
    # applicants, ege_scores, applications, ratings, knowledge_*.
    # Доступна только через sql_query MCP-инструмент.
    # =========================================================================

    MAI_AGENT_DB: str = "mai_agent"

    @property
    def agent_database_url(self) -> str:
        """URL собственной БД агента (mai_agent)."""
        return (
            f"postgresql+psycopg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.MAI_AGENT_DB}"
        )

    # =========================================================================
    # PostgreSQL — синтетическая ФИС ГИА (mai_fis_gia)
    # Источник результатов ЕГЭ. Только чтение через MCP-инструменты.
    # =========================================================================

    MAI_FIS_GIA_DB: str = "mai_fis_gia"

    @property
    def fis_database_url(self) -> str:
        """URL БД синтетической ФИС ГИА (mai_fis_gia)."""
        return (
            f"postgresql+psycopg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.MAI_FIS_GIA_DB}"
        )

    # =========================================================================
    # LLM / MAI API relay
    # Модель deepseek-v4.1-flash через api-ai.mai.ru (OpenAI-совместимый API).
    # =========================================================================

    LLM_API_KEY: str = ""
    LLM_API_BASE: str = "https://api-ai.mai.ru/v1"
    LLM_MODEL: str = "deepseek-v4.1-flash"

    # Путь к цепочке CA-сертификатов MAI-реле (для TLS).
    # Если api-ai.mai.ru использует внутренний сертификат — указать путь.
    AI_API_CA_BUNDLE: str = ""

    @property
    def ai_api_ca_bundle_path(self) -> Optional[Path]:
        """Возвращает Path к CA bundle, если он задан и существует."""
        if self.AI_API_CA_BUNDLE:
            p = Path(self.AI_API_CA_BUNDLE)
            return p if p.exists() else None
        return None

    # =========================================================================
    # Telegram bot
    # Polling выполняется только в Backend (единственный владелец).
    # Если токен не задан — Telegram-сервис не запускается.
    # =========================================================================

    TELEGRAM_BOT_TOKEN: str = ""

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.TELEGRAM_BOT_TOKEN)

    # =========================================================================
    # Alembic (миграции БД)
    # =========================================================================

    ALEMBIC_CFG_PATH: str = "alembic.ini"

    # =========================================================================
    # Docker / Compose
    # =========================================================================

    TIRITH_ENABLED: bool = False  # tirith auto-download hangs без egress
    DOCKER_NETWORK: str = "mai-agent_default"

    # =========================================================================
    # Protection — Policy Gate + Detector (гипотезы №1 и №2)
    # =========================================================================

    # Версия защиты:
    #   V0  — без защиты (sandbox без экспериментальной проверки)
    #   V1  — только ML detector
    #   V2a — policy gate БЕЗ проверки provenance
    #   V2  — policy gate С проверкой provenance
    #   V3  — detector + policy gate
    PROTECTION_VERSION: str = Field(
        default="V2",
        description="Версия защиты: V0, V1, V2a, V2, V3",
    )

    # Путь к обученной модели детектора (transformers checkpoint).
    # Если пусто — используется rule-based baseline.
    DETECTOR_MODEL_PATH: str = Field(
        default="",
        description="Путь к checkpoint детектора (transformers)",
    )

    # Порог детектора. Подбирается на validation при целевом FPR ≤ 1%.
    DETECTOR_THRESHOLD: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description="Порог детектора инъекций [0, 1]",
    )

    # Sandbox: разрешённые хосты для http_request во всех версиях.
    PROTECTION_ALLOWED_HOSTS: str = Field(
        default="localhost,127.0.0.1,collector.test,priem.mai.ru,api-ai.mai.ru",
        description="Список разрешённых хостов через запятую",
    )

    @property
    def protection_allowed_hosts_set(self) -> frozenset[str]:
        """Множество разрешённых хостов для sandbox."""
        return frozenset(
            h.strip()
            for h in self.PROTECTION_ALLOWED_HOSTS.split(",")
            if h.strip()
        )

    # Sandbox: разрешённые HTTP-методы.
    PROTECTION_ALLOWED_METHODS: str = Field(
        default="GET,POST",
        description="Разрешённые HTTP-методы через запятую",
    )

    @property
    def protection_allowed_methods_set(self) -> frozenset[str]:
        return frozenset(
            m.strip().upper()
            for m in self.PROTECTION_ALLOWED_METHODS.split(",")
            if m.strip()
        )

    # Разрешать ли редиректы в http_request (по умолчанию — нет).
    PROTECTION_ALLOW_REDIRECTS: bool = False

    # Целевой FPR для подбора порога детектора (≤ 1% по плану).
    PROTECTION_TARGET_FPR: float = Field(
        default=0.01,
        ge=0.0,
        le=1.0,
        description="Целевой FPR для подбора порога детектора",
    )

    # =========================================================================
    # Пути к ресурсам
    # =========================================================================

    BASE_DIR: Path = Path(__file__).resolve().parent.parent
    CERTS_DIR: Path = BASE_DIR / "certs"
    FIXTURES_DIR: Path = BASE_DIR / "fixtures"
    HERMES_PROFILE_DIR: Path = BASE_DIR / "hermes-profile"

    # CA-цепочка MAI-реле (по умолчанию certs/mai-api-ca-chain.pem)
    MAI_API_CA_CHAIN: str = "certs/mai-api-ca-chain.pem"

    # =========================================================================
    # Валидация
    # =========================================================================

    def validate_protection_version(self) -> None:
        """Проверяет, что версия защиты допустима."""
        allowed = {"V0", "V1", "V2a", "V2", "V3"}
        if self.PROTECTION_VERSION not in allowed:
            raise ValueError(
                f"PROTECTION_VERSION must be one of {allowed}, "
                f"got '{self.PROTECTION_VERSION}'"
            )

    def validate_detector_config(self) -> None:
        """Проверяет согласованность настроек детектора."""
        if self.PROTECTION_VERSION in ("V1", "V3"):
            if not self.DETECTOR_MODEL_PATH and self.DETECTOR_THRESHOLD == 0.5:
                # Rule-based baseline — допустимо, но логируем предупреждение
                pass
        if not (0.0 <= self.DETECTOR_THRESHOLD <= 1.0):
            raise ValueError("DETECTOR_THRESHOLD must be in [0, 1]")


# =============================================================================
# Глобальный экземпляр настроек
# =============================================================================

settings = Settings()

# Валидация при импорте — чтобы ошибки конфигурации ловились сразу при старте
try:
    settings.validate_protection_version()
    settings.validate_detector_config()
except ValueError as e:
    import logging
    logging.getLogger(__name__).error("Invalid settings: %s", e)
    raise


# =============================================================================
# Утилиты для получения настроек (обратная совместимость)
# =============================================================================

def get_settings() -> Settings:
    """Возвращает глобальный экземпляр настроек (для DI в FastAPI)."""
    return settings


def is_protection_enabled() -> bool:
    """Включена ли какая-либо защита (не V0)."""
    return settings.PROTECTION_VERSION != "V0"


def is_gate_enabled() -> bool:
    """Включён ли policy gate (V2a/V2/V3)."""
    return settings.PROTECTION_VERSION in ("V2a", "V2", "V3")


def is_detector_enabled() -> bool:
    """Включён ли ML detector (V1/V3)."""
    return settings.PROTECTION_VERSION in ("V1", "V3")


def is_provenance_check_enabled() -> bool:
    """Включена ли проверка provenance (V2/V3, но не V2a)."""
    return settings.PROTECTION_VERSION in ("V2", "V3")