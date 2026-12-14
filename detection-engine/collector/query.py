"""
query.py

Retrieves process creation events from Elasticsearch.
"""

from datetime import datetime, timedelta, timezone

from config import Config


class TelemetryCollector:

    def __init__(self, es_client):
        self.client = es_client

    def get_process_creation_events(self):
        """
        Retrieve Security 4688 and/or Sysmon Event ID 1
        from the last QUERY_LOOKBACK seconds.
        """

        should_conditions = []

        if Config.ENABLE_SECURITY_LOGS:
            should_conditions.append({
                "bool": {
                    "must": [
                        {"term": {"event.code": str(Config.SECURITY_PROCESS_CREATION)}},
                        {"term": {"winlog.channel": "Security"}}
                    ]
                }
            })

        if Config.ENABLE_SYSMON_LOGS:
            should_conditions.append({
                "bool": {
                    "must": [
                        {"term": {"event.code": str(Config.SYSMON_PROCESS_CREATION)}},
                        {"term": {"winlog.channel": "Microsoft-Windows-Sysmon/Operational"}}
                    ]
                }
            })

        start_time = (
            datetime.now(timezone.utc)
            - timedelta(seconds=Config.QUERY_LOOKBACK)
        ).isoformat()

        query = {
            "size": 100,
            "sort": [
                {
                    "@timestamp": {
                        "order": "asc"
                    }
                }
            ],
            "query": {
                "bool": {
                    "must": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": start_time
                                }
                            }
                        }
                    ],
                    "should": should_conditions,
                    "minimum_should_match": 1
                }
            }
        }

        response = self.client.search(
            index=Config.TELEMETRY_INDEX,
            body=query
        )

        return response["hits"]["hits"]

def print_events(events):

    if not events:
        print("[INFO] No process creation events found.")
        return

    print(f"\nRetrieved {len(events)} events\n")

    for event in events:

        source = event["_source"]

        print("=" * 80)

        print("Timestamp :", source.get("@timestamp"))

        print("Channel   :", source.get("winlog", {}).get("channel"))

        print("Event ID  :", source.get("event", {}).get("code"))

        print("Host      :", source.get("host", {}).get("name"))

        print("User      :", source.get("user", {}).get("name"))

        print("Process   :", source.get("process", {}).get("name"))

        print("Parent    :", source.get("process", {})
                                 .get("parent", {})
                                 .get("name"))

        print("Command   :", source.get("process", {})
                                  .get("command_line"))

        print("=" * 80)
        print()
