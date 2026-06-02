"""Replace detected PII spans with placeholder tokens.

Algorithm:
  1. Sort detections by start position (descending) so we can splice safely.
  2. For each detection, assign a placeholder via the mapping (same value → same placeholder).
  3. Return the sanitized text + the populated mapping.
"""
from __future__ import annotations

from .models import AnonymizationMapping, Detection


def anonymize(text: str, detections: list[Detection]) -> tuple[str, AnonymizationMapping]:
    """Return (sanitized_text, mapping)."""
    mapping = AnonymizationMapping()
    if not detections:
        return text, mapping

    # Sort descending by start so splicing doesn't shift earlier indices
    sorted_detections = sorted(detections, key=lambda d: d.start, reverse=True)

    chars = list(text)
    for det in sorted_detections:
        placeholder = mapping.get_or_create(det.value, det.category)
        chars[det.start:det.end] = list(placeholder)

    return "".join(chars), mapping
