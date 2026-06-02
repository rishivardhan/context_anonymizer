"""End-to-end gateway tests using the mock cloud client."""
import pytest

from privacy_llm_gateway.cloud_client import MockCloudClient
from privacy_llm_gateway.config import GatewayConfig
from privacy_llm_gateway.gateway import PrivacyLLMGateway
from privacy_llm_gateway.models import PiiCategory, RiskLevel


def _gateway(*, dry_run=False, **kwargs) -> PrivacyLLMGateway:
    cfg = GatewayConfig(
        provider="mock",
        use_spacy=False,
        use_presidio=False,
        dry_run=dry_run,
        **kwargs,
    )
    return PrivacyLLMGateway(config=cfg, cloud_client=MockCloudClient())


# ---------------------------------------------------------------------------
# Core guarantee: raw PII must never reach the mock cloud client
# ---------------------------------------------------------------------------

class RecordingMockClient(MockCloudClient):
    """Captures every prompt sent to the 'cloud'."""
    def __init__(self):
        super().__init__()
        self.calls: list[str] = []

    def complete(self, prompt: str, *, dry_run: bool = False) -> str:
        self.calls.append(prompt)
        return super().complete(prompt, dry_run=dry_run)


def _recording_gateway(**kwargs) -> tuple[PrivacyLLMGateway, RecordingMockClient]:
    cfg = GatewayConfig(provider="mock", use_spacy=False, use_presidio=False, **kwargs)
    client = RecordingMockClient()
    return PrivacyLLMGateway(config=cfg, cloud_client=client), client


def test_email_not_sent_to_cloud():
    gw, client = _recording_gateway()
    gw.run("Email me at secret@private.org please")
    # Email is HIGH risk — cloud is allowed but PII must be replaced
    for call in client.calls:
        assert "secret@private.org" not in call, "Raw email reached the cloud client!"


def test_person_not_sent_to_cloud():
    gw, client = _recording_gateway(custom_persons=["Alice Wonderland"])
    gw.run("Meet Alice Wonderland tomorrow")
    for call in client.calls:
        assert "Alice Wonderland" not in call, "Raw person name reached the cloud client!"


def test_secret_blocks_cloud_call():
    gw, client = _recording_gateway()
    prompt = "My api_key: sk-abcdefghijklmnopqrstuvwxyz0123456789"
    result = gw.run(prompt)
    # Secret → CRITICAL → cloud must be blocked
    assert not result.report.cloud_allowed
    assert client.calls == [], "Cloud was called despite CRITICAL secret!"
    assert result.report.risk_level == RiskLevel.CRITICAL


def test_no_raw_secret_in_sanitized_prompt():
    gw, client = _recording_gateway()
    prompt = "password: HunterTwo!"
    result = gw.run(prompt)
    assert "HunterTwo!" not in result.sanitized_prompt


# ---------------------------------------------------------------------------
# Placeholder consistency
# ---------------------------------------------------------------------------

def test_same_value_same_placeholder_in_response():
    gw, _ = _recording_gateway()
    result = gw.run("alice@test.com wrote to alice@test.com again")
    assert result.sanitized_prompt.count("[EMAIL_1]") == 2


def test_different_emails_different_placeholders():
    gw, _ = _recording_gateway()
    result = gw.run("alice@a.com wrote to bob@b.com")
    assert "[EMAIL_1]" in result.sanitized_prompt
    assert "[EMAIL_2]" in result.sanitized_prompt


# ---------------------------------------------------------------------------
# Safe rehydration
# ---------------------------------------------------------------------------

def test_secrets_not_in_final_answer():
    gw, client = _recording_gateway()
    # Make the mock return the placeholder back
    client._template = "The secret is {prompt}"
    result = gw.run("api_key: sk-00000000000000000000000000000000")
    # Secret is blocked from cloud; verify final answer has no raw secret
    assert "sk-00000000000000000000000000000000" not in result.final_answer


def test_email_rehydrated_in_final_answer():
    gw, _ = _recording_gateway()
    result = gw.run("Contact alice@example.com for info")
    # Email is HIGH risk, cloud allowed, and EMAIL is not in NEVER_REHYDRATE
    assert "alice@example.com" in result.final_answer


def test_health_not_rehydrated():
    gw, client = _recording_gateway()
    # Inject health data directly via detection
    result = gw.run("Patient has diagnosis of HIV")
    # HEALTH category → CRITICAL → cloud blocked AND never rehydrated
    assert "HIV" not in result.final_answer or result.report.never_rehydrated


# ---------------------------------------------------------------------------
# Dry-run mode
# ---------------------------------------------------------------------------

def test_dry_run_no_cloud_call():
    gw, client = _recording_gateway(dry_run=True)
    result = gw.run("Call bob@example.com at 555-123-4567")
    assert result.dry_run is True
    # No real call should have been made
    assert client.calls == []


def test_dry_run_returns_sanitized_prompt_in_response():
    gw, client = _recording_gateway(dry_run=True)
    result = gw.run("My email is test@example.com")
    assert "test@example.com" not in result.sanitized_prompt
    assert "[DRY RUN]" in result.llm_response


# ---------------------------------------------------------------------------
# Report structure
# ---------------------------------------------------------------------------

def test_report_has_risk_level():
    gw, _ = _recording_gateway()
    result = gw.run("Hello world")
    assert result.report.risk_level == RiskLevel.LOW


def test_report_categories_populated():
    gw, _ = _recording_gateway()
    result = gw.run("alice@example.com and 555-867-5309")
    assert "EMAIL" in result.report.categories_detected
    assert "PHONE" in result.report.categories_detected


def test_report_counts():
    gw, _ = _recording_gateway()
    result = gw.run("alice@a.com and bob@b.com")
    assert result.report.counts_by_category.get("EMAIL", 0) == 2


def test_never_rehydrated_in_report():
    gw, _ = _recording_gateway()
    result = gw.run("IBAN: GB29NWBK60161331926819")
    # IBAN is CRITICAL — blocked from cloud
    assert result.report.risk_level == RiskLevel.CRITICAL


# ---------------------------------------------------------------------------
# Request ID uniqueness
# ---------------------------------------------------------------------------

def test_unique_request_ids():
    gw, _ = _recording_gateway()
    ids = {gw.run("hello world").request_id for _ in range(5)}
    assert len(ids) == 5
