"""Risk classification and cloud-send policy.

Risk matrix
-----------
CRITICAL  → NEVER send to cloud (secrets, direct medical/legal/children IDs, bank numbers)
HIGH      → block by default unless explicitly overridden
MEDIUM    → warn and send
LOW       → send without warning
"""
from __future__ import annotations

from .models import AnonymizationMapping, Detection, PiiCategory, RiskLevel

# Categories that always produce CRITICAL risk and block cloud calls
_CRITICAL_BLOCK: frozenset[PiiCategory] = frozenset({
    PiiCategory.SECRET,
    PiiCategory.BANK_CARD,
    PiiCategory.IBAN,
    PiiCategory.HEALTH,
    PiiCategory.LEGAL,
    PiiCategory.CHILDREN,
    PiiCategory.ID_NUMBER,
})

# Categories that produce HIGH risk (send unless block_on_high is set)
_HIGH_RISK: frozenset[PiiCategory] = frozenset({
    PiiCategory.PERSON,
    PiiCategory.EMAIL,
    PiiCategory.PHONE,
    PiiCategory.ADDRESS,
    PiiCategory.DOB,
    PiiCategory.FINANCIAL,
    PiiCategory.LOCATION,
})

# Categories at MEDIUM risk
_MEDIUM_RISK: frozenset[PiiCategory] = frozenset({
    PiiCategory.USERNAME,
    PiiCategory.ORG,
    PiiCategory.PROJECT,
    PiiCategory.URL_TOKEN,
    PiiCategory.FILE_PATH,
})


class PolicyEngine:
    """Evaluate risk and decide whether to allow the cloud call."""

    def __init__(
        self,
        *,
        block_on_critical: bool = True,
        block_on_high: bool = False,
    ) -> None:
        self._block_on_critical = block_on_critical
        self._block_on_high = block_on_high

    def evaluate(
        self,
        detections: list[Detection],
        mapping: AnonymizationMapping,
        sanitized_prompt: str,
    ) -> tuple[RiskLevel, bool]:
        """Return (risk_level, cloud_allowed).

        Even if cloud is allowed, the sanitized_prompt (not the original)
        is what gets sent.  This method only decides *whether* to send at all.
        """
        if not detections:
            return RiskLevel.LOW, True

        categories = {d.category for d in detections}

        # Check critical first
        if categories & _CRITICAL_BLOCK:
            risk = RiskLevel.CRITICAL
            cloud_allowed = not self._block_on_critical
            return risk, cloud_allowed

        # High risk
        if categories & _HIGH_RISK:
            risk = RiskLevel.HIGH
            cloud_allowed = not self._block_on_high
            return risk, cloud_allowed

        # Medium risk
        if categories & _MEDIUM_RISK:
            return RiskLevel.MEDIUM, True

        return RiskLevel.LOW, True
