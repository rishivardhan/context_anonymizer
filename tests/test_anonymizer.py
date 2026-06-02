"""Tests for anonymizer / deanonymizer round-trip."""
import pytest

from privacy_llm_gateway.anonymizer import anonymize
from privacy_llm_gateway.deanonymizer import NEVER_REHYDRATE, deanonymize
from privacy_llm_gateway.models import AnonymizationMapping, Detection, PiiCategory


def _det(cat, value, start, end):
    return Detection(category=cat, value=value, start=start, end=end)


# --- Basic anonymization ---

def test_email_replaced():
    text = "Email alice@example.com now"
    d = _det(PiiCategory.EMAIL, "alice@example.com", 6, 23)
    sanitized, mapping = anonymize(text, [d])
    assert "alice@example.com" not in sanitized
    assert "[EMAIL_1]" in sanitized


def test_placeholder_format():
    text = "x@x.com"
    d = _det(PiiCategory.EMAIL, "x@x.com", 0, 7)
    sanitized, mapping = anonymize(text, [d])
    assert sanitized == "[EMAIL_1]"


def test_same_value_same_placeholder():
    """Same email twice → same placeholder."""
    text = "From a@b.com to a@b.com"
    d1 = _det(PiiCategory.EMAIL, "a@b.com", 5, 12)
    d2 = _det(PiiCategory.EMAIL, "a@b.com", 16, 23)
    sanitized, mapping = anonymize(text, [d1, d2])
    assert sanitized.count("[EMAIL_1]") == 2
    assert "[EMAIL_2]" not in sanitized


def test_multiple_categories_independent_counters():
    text = "alice@a.com and bob@b.com and John"
    detections = [
        _det(PiiCategory.EMAIL, "alice@a.com", 0, 11),
        _det(PiiCategory.EMAIL, "bob@b.com", 16, 25),
        _det(PiiCategory.PERSON, "John", 30, 34),
    ]
    sanitized, _ = anonymize(text, detections)
    assert "[EMAIL_1]" in sanitized
    assert "[EMAIL_2]" in sanitized
    assert "[PERSON_1]" in sanitized


def test_no_pii_passthrough():
    text = "Hello world"
    sanitized, mapping = anonymize(text, [])
    assert sanitized == text
    assert mapping.category_counts() == {}


# --- Rehydration ---

def test_rehydration_roundtrip():
    text = "Contact alice@example.com"
    d = _det(PiiCategory.EMAIL, "alice@example.com", 8, 25)
    sanitized, mapping = anonymize(text, [d])
    assert "alice@example.com" not in sanitized
    final, suppressed = deanonymize(sanitized, mapping)
    assert "alice@example.com" in final
    assert suppressed == []


def test_person_rehydrated():
    text = "John Smith is here"
    d = _det(PiiCategory.PERSON, "John Smith", 0, 10)
    sanitized, mapping = anonymize(text, [d])
    final, suppressed = deanonymize(sanitized, mapping)
    assert "John Smith" in final
    assert suppressed == []


# --- Safe rehydration (secrets never rehydrated) ---

def test_secret_never_rehydrated():
    text = "key: sk-SUPERSECRETKEY123456789012345678"
    d = _det(PiiCategory.SECRET, "sk-SUPERSECRETKEY123456789012345678", 5, 39)
    sanitized, mapping = anonymize(text, [d])
    assert "sk-SUPERSECRETKEY" not in sanitized
    final, suppressed = deanonymize(sanitized, mapping)
    assert "sk-SUPERSECRETKEY" not in final
    assert len(suppressed) == 1
    assert "[SECRET_1]" in suppressed


def test_bank_card_never_rehydrated():
    text = "Card: 4111111111111111"
    d = _det(PiiCategory.BANK_CARD, "4111111111111111", 6, 22)
    sanitized, mapping = anonymize(text, [d])
    final, suppressed = deanonymize(sanitized, mapping)
    assert "4111111111111111" not in final
    assert "[BANK_CARD_1]" in suppressed


def test_iban_never_rehydrated():
    text = "IBAN: GB29NWBK60161331926819"
    d = _det(PiiCategory.IBAN, "GB29NWBK60161331926819", 6, 28)
    sanitized, mapping = anonymize(text, [d])
    final, suppressed = deanonymize(sanitized, mapping)
    assert "GB29NWBK60161331926819" not in final
    assert len(suppressed) == 1


def test_health_data_never_rehydrated():
    text = "Patient: diabetic_patient_007"
    d = _det(PiiCategory.HEALTH, "diabetic_patient_007", 9, 29)
    sanitized, mapping = anonymize(text, [d])
    final, suppressed = deanonymize(sanitized, mapping)
    assert "diabetic_patient_007" not in final
    assert len(suppressed) == 1


def test_unknown_placeholder_left_as_is():
    mapping = AnonymizationMapping()
    result, suppressed = deanonymize("Hello [UNKNOWN_99] world", mapping)
    assert result == "Hello [UNKNOWN_99] world"
    assert suppressed == []
