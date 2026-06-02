"""Tests for the PolicyEngine risk classifier."""
import pytest

from privacy_llm_gateway.models import AnonymizationMapping, Detection, PiiCategory, RiskLevel
from privacy_llm_gateway.policy_engine import PolicyEngine


def _det(cat: PiiCategory) -> Detection:
    return Detection(category=cat, value="x", start=0, end=1, confidence=1.0)


def _eval(*categories: PiiCategory) -> tuple[RiskLevel, bool]:
    engine = PolicyEngine(block_on_critical=True)
    detections = [_det(c) for c in categories]
    mapping = AnonymizationMapping()
    return engine.evaluate(detections, mapping, "")


def test_no_pii_low_allowed():
    risk, allowed = _eval()
    assert risk == RiskLevel.LOW
    assert allowed is True


def test_secret_critical_blocked():
    risk, allowed = _eval(PiiCategory.SECRET)
    assert risk == RiskLevel.CRITICAL
    assert allowed is False


def test_bank_card_critical_blocked():
    risk, allowed = _eval(PiiCategory.BANK_CARD)
    assert risk == RiskLevel.CRITICAL
    assert allowed is False


def test_health_critical_blocked():
    risk, allowed = _eval(PiiCategory.HEALTH)
    assert risk == RiskLevel.CRITICAL
    assert allowed is False


def test_children_critical_blocked():
    risk, allowed = _eval(PiiCategory.CHILDREN)
    assert risk == RiskLevel.CRITICAL
    assert allowed is False


def test_legal_critical_blocked():
    risk, allowed = _eval(PiiCategory.LEGAL)
    assert risk == RiskLevel.CRITICAL
    assert allowed is False


def test_email_high_allowed_by_default():
    risk, allowed = _eval(PiiCategory.EMAIL)
    assert risk == RiskLevel.HIGH
    assert allowed is True


def test_person_high_allowed_by_default():
    risk, allowed = _eval(PiiCategory.PERSON)
    assert risk == RiskLevel.HIGH
    assert allowed is True


def test_org_medium_allowed():
    risk, allowed = _eval(PiiCategory.ORG)
    assert risk == RiskLevel.MEDIUM
    assert allowed is True


def test_username_medium_allowed():
    risk, allowed = _eval(PiiCategory.USERNAME)
    assert risk == RiskLevel.MEDIUM
    assert allowed is True


def test_mixed_secret_and_email_is_critical():
    """When both SECRET and EMAIL present, CRITICAL wins."""
    risk, allowed = _eval(PiiCategory.EMAIL, PiiCategory.SECRET)
    assert risk == RiskLevel.CRITICAL
    assert allowed is False


def test_block_on_critical_false_allows_critical():
    engine = PolicyEngine(block_on_critical=False)
    detections = [_det(PiiCategory.SECRET)]
    risk, allowed = engine.evaluate(detections, AnonymizationMapping(), "")
    assert risk == RiskLevel.CRITICAL
    assert allowed is True  # override in effect
