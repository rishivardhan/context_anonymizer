"""Tests for the regex-based PII detection layer."""
import pytest

from privacy_llm_gateway.config import GatewayConfig
from privacy_llm_gateway.models import PiiCategory
from privacy_llm_gateway.pii_detector import PiiDetector


@pytest.fixture()
def detector() -> PiiDetector:
    cfg = GatewayConfig(use_spacy=False, use_presidio=False)
    return PiiDetector(cfg)


def _categories(detections) -> set[PiiCategory]:
    return {d.category for d in detections}


def _values(detections) -> set[str]:
    return {d.value for d in detections}


# --- Email ---

def test_detects_email(detector):
    d = detector.detect("Contact alice@example.com for help")
    assert PiiCategory.EMAIL in _categories(d)
    assert "alice@example.com" in _values(d)


def test_detects_multiple_emails(detector):
    d = detector.detect("alice@a.com and bob@b.org")
    emails = [x.value for x in d if x.category == PiiCategory.EMAIL]
    assert len(emails) == 2


# --- Phone ---

def test_detects_us_phone(detector):
    d = detector.detect("Call me at 555-867-5309 please")
    assert PiiCategory.PHONE in _categories(d)


def test_detects_international_phone(detector):
    d = detector.detect("My number is +44 7911 123456")
    assert PiiCategory.PHONE in _categories(d)


# --- IBAN ---

def test_detects_iban(detector):
    d = detector.detect("Send to GB29NWBK60161331926819")
    assert PiiCategory.IBAN in _categories(d)


# --- Bank card ---

def test_detects_visa_card(detector):
    d = detector.detect("Card: 4111 1111 1111 1111")
    assert PiiCategory.BANK_CARD in _categories(d)


# --- Secret / API key ---

def test_detects_api_key(detector):
    d = detector.detect("api_key: sk-abc123DEFGHIJKLMNOPQRSTUVWXYZ0123456789")
    assert PiiCategory.SECRET in _categories(d)


def test_detects_password(detector):
    d = detector.detect("password: SuperSecret99!")
    assert PiiCategory.SECRET in _categories(d)


def test_detects_aws_access_key(detector):
    d = detector.detect("key = AKIAIOSFODNN7EXAMPLE")
    assert PiiCategory.SECRET in _categories(d)


def test_detects_private_key(detector):
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    d = detector.detect(pem)
    assert PiiCategory.SECRET in _categories(d)


# --- File paths ---

def test_detects_unix_path(detector):
    d = detector.detect("Config at /home/alice/.ssh/id_rsa")
    assert PiiCategory.FILE_PATH in _categories(d)


def test_detects_windows_path(detector):
    d = detector.detect(r"Stored in C:\Users\Bob\Documents\secret.txt")
    assert PiiCategory.FILE_PATH in _categories(d)


# --- Date of birth ---

def test_detects_dob(detector):
    d = detector.detect("Born on 15/03/1990")
    assert PiiCategory.DOB in _categories(d)


# --- URL with token ---

def test_detects_url_token(detector):
    d = detector.detect("See https://api.example.com/auth?token=abc123xyz for access")
    assert PiiCategory.URL_TOKEN in _categories(d)


# --- Health ---

def test_detects_health_keyword(detector):
    d = detector.detect("patient has diagnosis of diabetes")
    assert PiiCategory.HEALTH in _categories(d)


# --- Children ---

def test_detects_children_data(detector):
    d = detector.detect("student_id=12345 for the minor")
    assert PiiCategory.CHILDREN in _categories(d)


# --- Custom dictionary ---

def test_custom_person(detector):
    cfg = GatewayConfig(use_spacy=False, use_presidio=False, custom_persons=["Voldemort"])
    d = PiiDetector(cfg).detect("I am Voldemort the wizard")
    assert PiiCategory.PERSON in _categories(d)
    assert "Voldemort" in _values(d)


def test_custom_org(detector):
    cfg = GatewayConfig(use_spacy=False, use_presidio=False, custom_orgs=["AcmeCorp"])
    d = PiiDetector(cfg).detect("Work at AcmeCorp today")
    assert PiiCategory.ORG in _categories(d)


# --- No false positive on clean text ---

def test_no_detection_clean(detector):
    d = detector.detect("The quick brown fox jumps over the lazy dog.")
    assert d == []
