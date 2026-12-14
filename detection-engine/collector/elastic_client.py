"""
elastic_client.py

Creates and manages the Elasticsearch connection.
"""

from elasticsearch import Elasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError

from config import Config


class ElasticClient:
    """
    Elasticsearch client wrapper.
    """

    def __init__(self):

        Config.validate()

        scheme = "https" if Config.USE_SSL else "http"

        self.client = Elasticsearch(
            hosts=[
                {
                    "host": Config.ELASTIC_HOST,
                    "port": Config.ELASTIC_PORT,
                    "scheme": scheme
                }
            ],
            basic_auth=(
                Config.ELASTIC_USERNAME,
                Config.ELASTIC_PASSWORD
            ),
            verify_certs=Config.VERIFY_CERTS,
            request_timeout=Config.REQUEST_TIMEOUT
        )

    def connect(self):
        """
        Verify the Elasticsearch connection.

        Returns:
            Elasticsearch client instance.

        Raises:
            RuntimeError if the connection fails.
        """
        try:

            if self.client.ping():
                print("[INFO] Connected to Elasticsearch.")
                return self.client

            raise RuntimeError("Failed to connect to Elasticsearch.")

        except ESConnectionError as error:
            raise RuntimeError(
                f"Unable to establish Elasticsearch connection.\n{error}"
            )
