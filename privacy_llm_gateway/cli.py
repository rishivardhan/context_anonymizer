"""Command-line interface.

Usage
-----
    python -m privacy_llm_gateway.cli "My email is alice@example.com"
    python -m privacy_llm_gateway.cli "prompt" --provider mock --dry-run --json
    privacy-llm-gateway "prompt" --provider openai --model gpt-4o-mini
"""
from __future__ import annotations

import json
import sys

import click

from .config import GatewayConfig
from .gateway import PrivacyLLMGateway


@click.command("privacy-llm-gateway")
@click.argument("prompt")
@click.option("--provider", default=None, help="LLM provider: mock | openai | anthropic")
@click.option("--model", default=None, help="Model name (e.g. gpt-4o-mini)")
@click.option("--dry-run", is_flag=True, default=False, help="Skip real cloud call")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output JSON")
@click.option("--log-file", default=None, help="Path to append audit log (NDJSON)")
@click.option("--custom-persons", default="", help="Comma-separated names to always redact")
@click.option("--custom-orgs", default="", help="Comma-separated org names to always redact")
@click.option("--custom-projects", default="", help="Comma-separated project names to always redact")
def cli(
    prompt: str,
    provider: str | None,
    model: str | None,
    dry_run: bool,
    as_json: bool,
    log_file: str | None,
    custom_persons: str,
    custom_orgs: str,
    custom_projects: str,
) -> None:
    """GDPR-aware privacy gateway for cloud LLM calls."""
    from pathlib import Path  # noqa: PLC0415

    overrides: dict = {}
    if provider:
        overrides["provider"] = provider
    if model:
        overrides["model"] = model
    if dry_run:
        overrides["dry_run"] = True
    if log_file:
        overrides["audit_log_file"] = Path(log_file)
    if custom_persons:
        overrides["custom_persons"] = [p.strip() for p in custom_persons.split(",") if p.strip()]
    if custom_orgs:
        overrides["custom_orgs"] = [o.strip() for o in custom_orgs.split(",") if o.strip()]
    if custom_projects:
        overrides["custom_projects"] = [p.strip() for p in custom_projects.split(",") if p.strip()]

    config = GatewayConfig(**overrides) if overrides else GatewayConfig()
    gateway = PrivacyLLMGateway(config)
    result = gateway.run(prompt)

    if result.error:
        click.echo(f"ERROR: {result.error}", err=True)
        sys.exit(1)

    if as_json:
        output = {
            "request_id": result.request_id,
            "sanitized_prompt": result.sanitized_prompt,
            "llm_response": result.llm_response,
            "final_answer": result.final_answer,
            "report": {
                "risk_level": result.report.risk_level.value,
                "categories_detected": result.report.categories_detected,
                "counts_by_category": result.report.counts_by_category,
                "cloud_allowed": result.report.cloud_allowed,
                "placeholders_used": result.report.placeholders_used,
                "never_rehydrated": result.report.never_rehydrated,
            },
            "provider": result.provider,
            "latency_ms": result.latency_ms,
            "dry_run": result.dry_run,
        }
        click.echo(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        click.echo(f"Risk level  : {result.report.risk_level.value}")
        click.echo(f"Cloud sent  : {result.report.cloud_allowed}")
        click.echo(f"Provider    : {result.provider}")
        click.echo(f"Dry run     : {result.dry_run}")
        click.echo(f"Categories  : {', '.join(result.report.categories_detected) or 'none'}")
        click.echo(f"Redacted    : {result.report.counts_by_category}")
        click.echo()
        click.echo("--- Sanitized prompt ---")
        click.echo(result.sanitized_prompt)
        click.echo()
        click.echo("--- LLM response ---")
        click.echo(result.llm_response)
        click.echo()
        click.echo("--- Final answer (rehydrated) ---")
        click.echo(result.final_answer)
        if result.report.never_rehydrated:
            click.echo()
            click.echo(
                f"NOTE: {len(result.report.never_rehydrated)} placeholder(s) were NOT rehydrated "
                f"for safety: {result.report.never_rehydrated}"
            )


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
