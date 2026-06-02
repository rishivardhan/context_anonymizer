"""CLI smoke tests using Click's test runner."""
import json

import pytest
from click.testing import CliRunner

from privacy_llm_gateway.cli import cli


@pytest.fixture()
def runner():
    return CliRunner()


def test_cli_basic(runner):
    result = runner.invoke(cli, ["Hello world", "--provider", "mock", "--dry-run"])
    assert result.exit_code == 0
    assert "Risk level" in result.output


def test_cli_json_output(runner):
    result = runner.invoke(cli, ["test@example.com", "--provider", "mock", "--dry-run", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "request_id" in data
    assert "report" in data
    assert "risk_level" in data["report"]


def test_cli_json_no_raw_pii(runner):
    result = runner.invoke(
        cli,
        ["My email is alice@secret.org", "--provider", "mock", "--dry-run", "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    # Raw email must not appear in sanitized_prompt
    assert "alice@secret.org" not in data["sanitized_prompt"]


def test_cli_secret_blocked(runner):
    result = runner.invoke(
        cli,
        ["api_key: sk-abcdefghijklmnopqrstuvwxyz0123456789", "--provider", "mock", "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["report"]["risk_level"] == "CRITICAL"
    assert data["report"]["cloud_allowed"] is False


def test_cli_dry_run_flag(runner):
    result = runner.invoke(
        cli, ["hello", "--provider", "mock", "--dry-run", "--json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["dry_run"] is True


def test_cli_custom_persons(runner):
    result = runner.invoke(
        cli,
        ["Talk to Voldemort today", "--provider", "mock", "--dry-run",
         "--custom-persons", "Voldemort", "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "Voldemort" not in data["sanitized_prompt"]
