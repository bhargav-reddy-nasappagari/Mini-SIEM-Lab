
"""
config.py

Centralized configuration for the Mini SIEM Detection Engine.
Sensitive credentials are loaded from environment variables.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from the project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


class Config:

    # -----------------------------
    # Elasticsearch Configuration
    # -----------------------------
    ELASTIC_HOST = os.getenv("ELASTIC_HOST", "10.0.2.4")
    ELASTIC_PORT = int(os.getenv("ELASTIC_PORT", "9200"))

    ELASTIC_USERNAME = os.getenv("ELASTIC_USERNAME", "elastic")
    ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD")

    USE_SSL = True
    VERIFY_CERTS = False

    REQUEST_TIMEOUT = 30

    # -----------------------------
    # Index Configuration
    # -----------------------------
    TELEMETRY_INDEX = "winlogbeat-*"
    ALERT_INDEX = "siem-alerts"

    # -----------------------------
    # Detection Engine Configuration
    # -----------------------------
    POLLING_INTERVAL = 30
    QUERY_LOOKBACK = 30

    SECURITY_PROCESS_CREATION = 4688
    SYSMON_PROCESS_CREATION = 1

    ENABLE_SECURITY_LOGS = True
    ENABLE_SYSMON_LOGS = True

    # -----------------------------
    # Logging
    # -----------------------------
    LOG_LEVEL = "INFO"

    # -----------------------------
    # Configuration Validation
    # -----------------------------
    @classmethod
    def validate(cls):

        if not cls.ELASTIC_PASSWORD:
            raise RuntimeError(
                "ELASTIC_PASSWORD is not configured. "
                "Set it in the project .env file."
            )
