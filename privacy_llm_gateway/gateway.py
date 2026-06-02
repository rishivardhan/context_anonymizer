"""Main orchestrator: PrivacyLLMGateway.

Full pipeline
-------------
raw prompt
  → PiiDetector.detect()
  → anonymizer.anonymize()           (build mapping, replace spans)
  → PolicyEngine.evaluate()          (risk level + cloud_allowed)
  → CloudClient.complete()           (send sanitized text; blocked if CRITICAL)
  → deanonymizer.deanonymize()       (rehydrate safe placeholders)
  → AuditLogger.log()
  → GatewayResponse
"""
from __future__ import annotations

import time
import uuid
from typing import Any

from .anonymizer import anonymize
from .audit_logger import AuditLogger
from .cloud_client import BaseCloudClient, build_client
from .config import GatewayConfig, default_config
from .deanonymizer import deanonymize
from .models import GatewayResponse, RedactionReport, RiskLevel
from .pii_detector import PiiDetector
from .policy_engine import PolicyEngine


class PrivacyLLMGateway:
    """High-level entry point.

    Usage::

        gw = PrivacyLLMGateway()
        result = gw.run("My email is alice@example.com")
        print(result.final_answer)
        print(result.report)
    """

    def __init__(
        self,
        config: GatewayConfig | None = None,
        *,
        cloud_client: BaseCloudClient | None = None,
    ) -> None:
        self._config = config or default_config
        self._detector = PiiDetector(self._config)
        self._policy = PolicyEngine(block_on_critical=self._config.block_on_critical)
        self._client = cloud_client or build_client(self._config)
        self._auditor = AuditLogger(self._config.audit_log_file)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self, prompt: str, **config_overrides: Any) -> GatewayResponse:
        """Process *prompt* through the full privacy pipeline."""
        request_id = str(uuid.uuid4())
        t_start = time.monotonic()

        # Apply any per-call config overrides (simple attribute overrides)
        cfg = self._config
        if config_overrides:
            cfg = cfg.model_copy(update=config_overrides)

        dry_run = cfg.dry_run

        try:
            # 1. Detect PII
            detections = self._detector.detect(prompt)

            # 2. Anonymize
            sanitized_prompt, mapping = anonymize(prompt, detections)

            # 3. Policy evaluation
            risk_level, cloud_allowed = self._policy.evaluate(
                detections, mapping, sanitized_prompt
            )

            # 4. Cloud call (or dry-run bypass)
            if not cloud_allowed:
                llm_response = (
                    f"[BLOCKED] Cloud call suppressed — risk level {risk_level.value}. "
                    f"Sanitized prompt was: {sanitized_prompt}"
                )
            elif dry_run:
                llm_response = f"[DRY RUN] {sanitized_prompt}"
            else:
                llm_response = self._client.complete(sanitized_prompt, dry_run=False)

            # 5. Rehydrate response
            final_answer, never_rehydrated = deanonymize(llm_response, mapping)

            # 6. Build report
            categories = sorted({d.category.value for d in detections})
            report = RedactionReport(
                categories_detected=categories,
                counts_by_category=mapping.category_counts(),
                risk_level=risk_level,
                cloud_allowed=cloud_allowed,
                placeholders_used=sorted(mapping.all_placeholders().keys()),
                never_rehydrated=never_rehydrated,
            )

            latency_ms = (time.monotonic() - t_start) * 1000
            response = GatewayResponse(
                request_id=request_id,
                sanitized_prompt=sanitized_prompt,
                llm_response=llm_response,
                final_answer=final_answer,
                report=report,
                provider=cfg.provider,
                latency_ms=latency_ms,
                dry_run=dry_run,
            )

        except Exception as exc:  # noqa: BLE001
            latency_ms = (time.monotonic() - t_start) * 1000
            response = GatewayResponse(
                request_id=request_id,
                sanitized_prompt="",
                llm_response="",
                final_answer="",
                report=RedactionReport(
                    categories_detected=[],
                    counts_by_category={},
                    risk_level=RiskLevel.CRITICAL,
                    cloud_allowed=False,
                    placeholders_used=[],
                    never_rehydrated=[],
                ),
                provider=cfg.provider,
                latency_ms=latency_ms,
                dry_run=dry_run,
                error=str(exc),
            )

        self._auditor.log(response)
        return response
