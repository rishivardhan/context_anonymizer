"""Shared data models used across the package."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class PiiCategory(str, Enum):
    PERSON = "PERSON"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    ADDRESS = "ADDRESS"
    DOB = "DOB"
    IBAN = "IBAN"
    BANK_CARD = "BANK_CARD"
    ID_NUMBER = "ID_NUMBER"
    USERNAME = "USERNAME"
    ORG = "ORG"
    PROJECT = "PROJECT"
    URL_TOKEN = "URL_TOKEN"
    SECRET = "SECRET"       # API keys, passwords, tokens, private keys
    FILE_PATH = "FILE_PATH"
    HEALTH = "HEALTH"
    LEGAL = "LEGAL"
    FINANCIAL = "FINANCIAL"
    CHILDREN = "CHILDREN"
    LOCATION = "LOCATION"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class Detection:
    category: PiiCategory
    value: str          # raw PII value — only ever kept in-memory mapping
    start: int
    end: int
    confidence: float = 1.0
    source: str = "regex"   # "regex" | "spacy" | "presidio" | "custom"


@dataclass
class AnonymizationMapping:
    """Bidirectional map: raw_value ↔ placeholder, scoped to a single request."""
    _fwd: dict[str, str] = field(default_factory=dict)   # raw → placeholder
    _rev: dict[str, str] = field(default_factory=dict)   # placeholder → raw
    _counters: dict[str, int] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def get_or_create(self, value: str, category: PiiCategory) -> str:
        if value in self._fwd:
            return self._fwd[value]
        cat = category.value
        self._counters[cat] = self._counters.get(cat, 0) + 1
        placeholder = f"[{cat}_{self._counters[cat]}]"
        self._fwd[value] = placeholder
        self._rev[placeholder] = value
        return placeholder

    def placeholder_for(self, value: str) -> str | None:
        return self._fwd.get(value)

    def original_for(self, placeholder: str) -> str | None:
        return self._rev.get(placeholder)

    def all_placeholders(self) -> dict[str, str]:
        return dict(self._rev)

    def category_counts(self) -> dict[str, int]:
        return dict(self._counters)


@dataclass
class GatewayRequest:
    prompt: str
    config_overrides: dict[str, Any] = field(default_factory=dict)


@dataclass
class RedactionReport:
    categories_detected: list[str]
    counts_by_category: dict[str, int]
    risk_level: RiskLevel
    cloud_allowed: bool
    placeholders_used: list[str]
    never_rehydrated: list[str]   # placeholders permanently suppressed


@dataclass
class GatewayResponse:
    request_id: str
    sanitized_prompt: str
    llm_response: str
    final_answer: str             # after rehydration
    report: RedactionReport
    provider: str
    latency_ms: float
    dry_run: bool = False
    error: str | None = None
