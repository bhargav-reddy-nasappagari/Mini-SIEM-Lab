"""
config.py

Centralized configuration for the Mini SIEM Detection Engine.
Modify this file when deploying to another environment.
"""


class Config:
    # -----------------------------
    # Elasticsearch Configuration
    # -----------------------------
    ELASTIC_HOST = "10.0.2.4"
    ELASTIC_PORT = 9200

    ELASTIC_USERNAME = "elastic"
    ELASTIC_PASSWORD = "U43cYc-v-t7y-wS4QA0A"

    USE_SSL = True
    VERIFY_CERTS = False      # False for lab using self-signed certificates

    REQUEST_TIMEOUT = 30

    # -----------------------------
    # Index Configuration
    # -----------------------------
    TELEMETRY_INDEX = "winlogbeat-*"
    ALERT_INDEX = "siem-alerts"

    # -----------------------------
    # Detection Engine Configuration
    # -----------------------------
    POLLING_INTERVAL = 30      # seconds

    # Query the last N seconds of telemetry
    QUERY_LOOKBACK = 30

    # Process Creation Events
    SECURITY_PROCESS_CREATION = 4688
    SYSMON_PROCESS_CREATION = 1

    # Choose which event sources to query
    ENABLE_SECURITY_LOGS = True
    ENABLE_SYSMON_LOGS = True

    # -----------------------------
    # Logging
    # -----------------------------
    LOG_LEVEL = "INFO"
