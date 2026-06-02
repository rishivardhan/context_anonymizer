"""Rehydrate placeholders in the LLM response.

Safety rule: certain high-risk categories are NEVER rehydrated by default.
This prevents accidental leakage of secrets, credentials, and sensitive identifiers
back into the final answer even if the LLM echoes the placeholder.
"""
from __future__ import annotations

import re

from .models import AnonymizationMapping, PiiCategory

# Categories that must never be rehydrated (irrespective of user settings)
NEVER_REHYDRATE: frozenset[PiiCategory] = frozenset({
    PiiCategory.SECRET,
    PiiCategory.BANK_CARD,
    PiiCategory.IBAN,
    PiiCategory.ID_NUMBER,
    PiiCategory.HEALTH,
    PiiCategory.CHILDREN,
    PiiCategory.LEGAL,
})

_PLACEHOLDER_RE = re.compile(r"\[([A-Z_]+)_(\d+)\]")


def deanonymize(
    text: str,
    mapping: AnonymizationMapping,
    *,
    never_rehydrate: frozenset[PiiCategory] = NEVER_REHYDRATE,
) -> tuple[str, list[str]]:
    """Return (rehydrated_text, list_of_permanently_suppressed_placeholders).

    Placeholders in `never_rehydrate` categories remain as-is in the output.
    """
    suppressed: list[str] = []

    def replacer(m: re.Match[str]) -> str:
        placeholder = m.group(0)               # e.g. [EMAIL_1]
        cat_str = m.group(1)                   # e.g. EMAIL
        original = mapping.original_for(placeholder)
        if original is None:
            return placeholder  # unknown placeholder — leave as-is

        try:
            cat = PiiCategory(cat_str)
        except ValueError:
            cat = None

        if cat in never_rehydrate:
            if placeholder not in suppressed:
                suppressed.append(placeholder)
            return placeholder  # keep the placeholder in output

        return original

    result = _PLACEHOLDER_RE.sub(replacer, text)
    return result, suppressed
