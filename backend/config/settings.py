"""Application configuration — loaded from environment variables."""

from __future__ import annotations

import os


class Settings:
    """
    BobGuard runtime settings.

    All values are read from environment variables.
    No credentials or secrets are hardcoded here.
    """

    # Service identity
    app_name: str = "BobGuard"
    app_version: str = "0.1.0"
    milestone: str = "1 — Governance Foundation"

    # Server
    host: str = os.getenv("BOBGUARD_HOST", "0.0.0.0")
    port: int = int(os.getenv("BOBGUARD_PORT", "8000"))
    debug: bool = os.getenv("BOBGUARD_DEBUG", "false").lower() == "true"

    # IBM / watsonx — not used in Milestone 1, reserved for future milestones
    # These are read-only references; they are NEVER set or logged here.
    ibm_cloud_api_key: str | None = os.getenv("IBM_CLOUD_API_KEY")
    watsonx_project_id: str | None = os.getenv("WATSONX_PROJECT_ID")
    watsonx_url: str | None = os.getenv("WATSONX_URL")


settings = Settings()
