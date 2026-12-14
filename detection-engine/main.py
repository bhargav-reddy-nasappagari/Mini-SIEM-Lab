import time

from collector.elastic_client import ElasticClient
from collector.query import TelemetryCollector
from collector.query import print_events

from config import Config


def main():

    es = ElasticClient().connect()

    collector = TelemetryCollector(es)

    while True:

        events = collector.get_process_creation_events()

        print_events(events)

        time.sleep(Config.POLLING_INTERVAL)


if __name__ == "__main__":
    main()
