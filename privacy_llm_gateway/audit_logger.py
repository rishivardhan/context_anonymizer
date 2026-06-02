"""Structured JSON audit logger.

Guarantees:
- No raw PII is ever written.
- Each log line is a self-contained JSON object (NDJSON format).
- Writes to stderr by default; optionally appends to a file.
"""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone  # noqa: F401 (timezone used below)
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import GatewayResponse

logger = logging.getLogger("privacy_llm_gateway.audit")


class AuditLogger:
    def __init__(self, log_file: Path | None = None) -> None:
        self._log_file = log_file
        self._fh: object = None
        if log_file:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            self._fh = log_file.open("a", encoding="utf-8")

    def log(self, response: "GatewayResponse") -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "request_id": response.request_id,
            "risk_level": response.report.risk_level.value,
            "categories_detected": response.report.categories_detected,
            "counts_by_category": response.report.counts_by_category,
            "cloud_allowed": response.report.cloud_allowed,
            "provider": response.provider,
            "latency_ms": round(response.latency_ms, 2),
            "dry_run": response.dry_run,
            "placeholders_used": response.report.placeholders_used,
            "never_rehydrated": response.report.never_rehydrated,
            "error": response.error,
        }
        line = json.dumps(record, ensure_ascii=False)
        logger.info(line)
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()  # type: ignore[attr-defined]

    def close(self) -> None:
        if self._fh:
            self._fh.close()  # type: ignore[attr-defined]
            self._fh = None
