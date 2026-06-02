"""Runtime configuration loaded from environment / .env file."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

load_dotenv()


class GatewayConfig(BaseModel):
    # --- Provider ---
    provider: Literal["openai", "anthropic", "mock"] = Field(
        default_factory=lambda: os.getenv("LLM_PROVIDER", "mock")
    )
    openai_api_key: str | None = Field(default_factory=lambda: os.getenv("OPENAI_API_KEY"))
    anthropic_api_key: str | None = Field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY"))
    openai_base_url: str = Field(
        default_factory=lambda: os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    )
    model: str = Field(default_factory=lambda: os.getenv("LLM_MODEL", "gpt-4o-mini"))

    # --- Detection ---
    use_spacy: bool = Field(default_factory=lambda: os.getenv("USE_SPACY", "false").lower() == "true")
    use_presidio: bool = Field(
        default_factory=lambda: os.getenv("USE_PRESIDIO", "false").lower() == "true"
    )
    # Comma-separated lists of known custom names/orgs/etc to always redact
    custom_persons: list[str] = Field(default_factory=list)
    custom_orgs: list[str] = Field(default_factory=list)
    custom_projects: list[str] = Field(default_factory=list)

    # --- Mapping / storage ---
    mapping_ttl_seconds: int | None = Field(
        default_factory=lambda: int(os.getenv("MAPPING_TTL", "0")) or None
    )
    mapping_file: Path | None = Field(default_factory=lambda: _parse_path("MAPPING_FILE"))
    mapping_encryption_key: str | None = Field(
        default_factory=lambda: os.getenv("MAPPING_ENCRYPTION_KEY")
    )

    # --- Policy ---
    block_on_critical: bool = True
    dry_run: bool = Field(
        default_factory=lambda: os.getenv("DRY_RUN", "false").lower() == "true"
    )

    # --- Logging ---
    audit_log_file: Path | None = Field(default_factory=lambda: _parse_path("AUDIT_LOG_FILE"))
    log_level: str = Field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))

    @field_validator("custom_persons", "custom_orgs", "custom_projects", mode="before")
    @classmethod
    def _split_csv(cls, v: object) -> list[str]:
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        if v is None:
            return []
        return list(v)

    model_config = {"arbitrary_types_allowed": True}


def _parse_path(env_var: str) -> Path | None:
    val = os.getenv(env_var)
    return Path(val) if val else None


# Module-level singleton; callers may replace with a custom instance.
default_config = GatewayConfig()
