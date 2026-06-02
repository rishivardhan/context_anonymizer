"""PII / sensitive-data detector with layered strategy.

Layer 1 (always): compiled regex patterns.
Layer 2 (optional): spaCy NER — activated when USE_SPACY=true and spacy is installed.
Layer 3 (optional): Microsoft Presidio — activated when USE_PRESIDIO=true and presidio is installed.
Layer 4 (always): custom dictionaries supplied in GatewayConfig.

Detections are merged and de-duplicated by span.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .models import Detection, PiiCategory

if TYPE_CHECKING:
    from .config import GatewayConfig

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

_PATTERNS: list[tuple[PiiCategory, re.Pattern[str]]] = [
    # Email
    (PiiCategory.EMAIL, re.compile(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    )),
    # Phone (international & local variants)
    (PiiCategory.PHONE, re.compile(
        r"(?<!\d)(\+?1?\s*[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})(?!\d)"
    )),
    # UK / EU phones
    (PiiCategory.PHONE, re.compile(
        r"(?<!\d)\+\d{1,3}[\s\-]?\d{1,4}[\s\-]?\d{4,10}(?!\d)"
    )),
    # Date of birth (various formats)
    (PiiCategory.DOB, re.compile(
        r"\b(?:0?[1-9]|[12]\d|3[01])[\/\-.](?:0?[1-9]|1[0-2])[\/\-.](?:19|20)\d{2}\b"
    )),
    (PiiCategory.DOB, re.compile(
        r"\b(?:19|20)\d{2}[\/\-.](?:0?[1-9]|1[0-2])[\/\-.](?:0?[1-9]|[12]\d|3[01])\b"
    )),
    # IBAN
    (PiiCategory.IBAN, re.compile(
        r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]{0,16})\b"
    )),
    # Credit/debit card numbers (Luhn-format)
    (PiiCategory.BANK_CARD, re.compile(
        r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4,7}\b"
    )),
    # Bank account numbers (generic 8–18 digit, guarded by context keywords)
    (PiiCategory.BANK_CARD, re.compile(
        r"(?i)(?:account|acct|bank)[^\d]{0,20}(\d{8,18})"
    )),
    # National ID / SSN / passport-style
    (PiiCategory.ID_NUMBER, re.compile(
        r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b"  # US SSN
    )),
    (PiiCategory.ID_NUMBER, re.compile(
        r"(?i)(?:passport|national\s+id|nid|id\s+no\.?)[^\d]{0,20}([A-Z0-9]{6,12})"
    )),
    # Username / handle
    (PiiCategory.USERNAME, re.compile(
        r"(?i)(?:username|user|login|handle|@)\s*[:\=]?\s*([A-Za-z0-9_.\-]{3,30})"
    )),
    # URLs containing tokens/secrets
    (PiiCategory.URL_TOKEN, re.compile(
        r"https?://[^\s\"'<>]*?(?:token|key|secret|auth|access)[^\s\"'<>]*"
    )),
    # API keys / secrets (generic high-entropy patterns)
    (PiiCategory.SECRET, re.compile(
        r"(?i)(?:api[_\-\s]?key|apikey|secret[_\-\s]?key|access[_\-\s]?token|"
        r"auth[_\-\s]?token|bearer)[^\S\r\n]*[:\=][^\S\r\n]*([A-Za-z0-9\-_./+]{20,})"
    )),
    # Passwords
    (PiiCategory.SECRET, re.compile(
        r"(?i)(?:password|passwd|pwd)[^\S\r\n]*[:\=][^\S\r\n]*(\S{4,})"
    )),
    # Private keys (PEM / OpenSSH)
    (PiiCategory.SECRET, re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        re.DOTALL,
    )),
    # AWS-style access keys
    (PiiCategory.SECRET, re.compile(
        r"\b(AKIA[0-9A-Z]{16})\b"
    )),
    # Generic long hex/base64 secrets (≥32 chars, context-guarded)
    (PiiCategory.SECRET, re.compile(
        r"(?i)(?:secret|token|key)[^\S\r\n]*[:\=][^\S\r\n]*([A-Fa-f0-9]{32,}|[A-Za-z0-9+/]{40,}=*)"
    )),
    # File paths
    (PiiCategory.FILE_PATH, re.compile(
        r"(?:/(?:home|users|var|etc|tmp|opt|srv)/[^\s\"',;]+)|"
        r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files)[^\s\"',;]*)"
    )),
    # Health keywords (very conservative — flag surrounding context)
    (PiiCategory.HEALTH, re.compile(
        r"(?i)\b(?:diagnosis|diagnosed with|medical record|patient id|mrn|"
        r"prescription|hiv|cancer|diabetes|mental health|therapy|icd[-\s]?\d+)\b"
    )),
    # Legal identifiers
    (PiiCategory.LEGAL, re.compile(
        r"(?i)\b(?:case number|docket|criminal record|conviction|attorney[-\s]client|"
        r"legal hold|subpoena|court order)\b"
    )),
    # Financial context
    (PiiCategory.FINANCIAL, re.compile(
        r"(?i)\b(?:tax\s+id|tin|ein|vat\s+number|gst\s+number|routing\s+number|"
        r"swift\s+code|sort\s+code)\b"
    )),
    # Children identifiers
    (PiiCategory.CHILDREN, re.compile(
        r"(?i)\b(?:student[\s_]?id|school\s+record|minor['\s]?s?(?:\s+name)?|"
        r"child\s+(?:id|name)|coppa|under\s+13)\b"
    )),
    # Location / coordinates
    (PiiCategory.LOCATION, re.compile(
        r"(?i)(?:gps|coordinates?|lat(?:itude)?|lon(?:gitude)?)[^\S\r\n]*[:\=][^\S\r\n]*"
        r"(-?\d{1,3}\.\d+)"
    )),
    (PiiCategory.LOCATION, re.compile(
        r"\b(-?\d{1,3}\.\d{4,})\s*,\s*(-?\d{1,3}\.\d{4,})\b"  # raw lat,lon
    )),
    # Address (heuristic)
    (PiiCategory.ADDRESS, re.compile(
        r"\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*\s+"
        r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|"
        r"Court|Ct|Place|Pl|Way|Terrace|Ter)\b"
    )),
    # ZIP code in US context
    (PiiCategory.ADDRESS, re.compile(
        r"\b\d{5}(?:[-\s]\d{4})?\b"
    )),
]

# ---------------------------------------------------------------------------
# Detector class
# ---------------------------------------------------------------------------


class PiiDetector:
    def __init__(self, config: "GatewayConfig") -> None:
        self._config = config
        self._spacy_nlp = None
        self._presidio_analyzer = None
        self._load_optional_engines()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self, text: str) -> list[Detection]:
        detections: list[Detection] = []
        detections.extend(self._detect_regex(text))
        if self._spacy_nlp is not None:
            detections.extend(self._detect_spacy(text))
        if self._presidio_analyzer is not None:
            detections.extend(self._detect_presidio(text))
        detections.extend(self._detect_custom(text))
        return _deduplicate(detections)

    # ------------------------------------------------------------------
    # Layer 1 — regex
    # ------------------------------------------------------------------

    def _detect_regex(self, text: str) -> list[Detection]:
        results: list[Detection] = []
        for category, pattern in _PATTERNS:
            for m in pattern.finditer(text):
                # If the pattern uses a capturing group use group(1), else group(0)
                if m.lastindex:
                    value = m.group(1)
                    start = m.start(1)
                    end = m.end(1)
                else:
                    value = m.group(0)
                    start = m.start()
                    end = m.end()
                results.append(Detection(
                    category=category,
                    value=value,
                    start=start,
                    end=end,
                    confidence=0.9,
                    source="regex",
                ))
        return results

    # ------------------------------------------------------------------
    # Layer 2 — spaCy
    # ------------------------------------------------------------------

    def _detect_spacy(self, text: str) -> list[Detection]:
        results: list[Detection] = []
        doc = self._spacy_nlp(text)
        _SPACY_MAP = {
            "PERSON": PiiCategory.PERSON,
            "ORG": PiiCategory.ORG,
            "GPE": PiiCategory.LOCATION,
            "LOC": PiiCategory.LOCATION,
            "FAC": PiiCategory.ADDRESS,
            "DATE": PiiCategory.DOB,
            "CARDINAL": None,
        }
        for ent in doc.ents:
            cat = _SPACY_MAP.get(ent.label_)
            if cat is None:
                continue
            results.append(Detection(
                category=cat,
                value=ent.text,
                start=ent.start_char,
                end=ent.end_char,
                confidence=0.85,
                source="spacy",
            ))
        return results

    # ------------------------------------------------------------------
    # Layer 3 — Presidio
    # ------------------------------------------------------------------

    def _detect_presidio(self, text: str) -> list[Detection]:
        from presidio_analyzer import AnalyzerEngine  # noqa: PLC0415
        results: list[Detection] = []
        _PRESIDIO_MAP = {
            "PERSON": PiiCategory.PERSON,
            "EMAIL_ADDRESS": PiiCategory.EMAIL,
            "PHONE_NUMBER": PiiCategory.PHONE,
            "IBAN_CODE": PiiCategory.IBAN,
            "CREDIT_CARD": PiiCategory.BANK_CARD,
            "CRYPTO": PiiCategory.SECRET,
            "DATE_TIME": PiiCategory.DOB,
            "NRP": PiiCategory.ID_NUMBER,
            "LOCATION": PiiCategory.LOCATION,
            "MEDICAL_LICENSE": PiiCategory.HEALTH,
            "URL": PiiCategory.URL_TOKEN,
            "US_SSN": PiiCategory.ID_NUMBER,
            "US_PASSPORT": PiiCategory.ID_NUMBER,
            "US_BANK_NUMBER": PiiCategory.BANK_CARD,
        }
        analyzer: AnalyzerEngine = self._presidio_analyzer
        presidio_results = analyzer.analyze(text=text, language="en")
        for r in presidio_results:
            cat = _PRESIDIO_MAP.get(r.entity_type)
            if cat is None:
                continue
            results.append(Detection(
                category=cat,
                value=text[r.start:r.end],
                start=r.start,
                end=r.end,
                confidence=r.score,
                source="presidio",
            ))
        return results

    # ------------------------------------------------------------------
    # Layer 4 — custom dictionaries
    # ------------------------------------------------------------------

    def _detect_custom(self, text: str) -> list[Detection]:
        results: list[Detection] = []
        rules: list[tuple[PiiCategory, list[str]]] = [
            (PiiCategory.PERSON, self._config.custom_persons),
            (PiiCategory.ORG, self._config.custom_orgs),
            (PiiCategory.PROJECT, self._config.custom_projects),
        ]
        for cat, terms in rules:
            for term in terms:
                if not term:
                    continue
                pattern = re.compile(r"\b" + re.escape(term) + r"\b", re.IGNORECASE)
                for m in pattern.finditer(text):
                    results.append(Detection(
                        category=cat,
                        value=m.group(0),
                        start=m.start(),
                        end=m.end(),
                        confidence=1.0,
                        source="custom",
                    ))
        return results

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _load_optional_engines(self) -> None:
        if self._config.use_spacy:
            try:
                import spacy  # noqa: PLC0415
                self._spacy_nlp = spacy.load("en_core_web_sm")
            except (ImportError, OSError):
                pass  # spaCy not installed or model missing — silently skip

        if self._config.use_presidio:
            try:
                from presidio_analyzer import AnalyzerEngine  # noqa: PLC0415
                self._presidio_analyzer = AnalyzerEngine()
            except ImportError:
                pass


# ---------------------------------------------------------------------------
# De-duplication helpers
# ---------------------------------------------------------------------------


def _deduplicate(detections: list[Detection]) -> list[Detection]:
    """Remove overlapping spans, keeping the highest-confidence detection."""
    if not detections:
        return []
    # Sort by start, then by descending confidence
    sorted_d = sorted(detections, key=lambda d: (d.start, -d.confidence))
    result: list[Detection] = []
    last_end = -1
    for d in sorted_d:
        if d.start >= last_end:
            result.append(d)
            last_end = d.end
        elif d.end > last_end and d.confidence > (result[-1].confidence if result else 0):
            # Replace last if this one has higher confidence and extends further
            result[-1] = d
            last_end = d.end
    return result
