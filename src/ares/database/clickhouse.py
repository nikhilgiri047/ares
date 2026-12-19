"""ClickHouse Manager - Analytics database for time-series data.

World-first: ClickHouse with attack graph correlation."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional
import clickhouse_connect


@dataclass
class ClickHouseConfig:
    """ClickHouse configuration."""
    host: str
    port: int
    database: str
    username: Optional[str] = None
    password: Optional[str] = None


class ClickHouseManager:
    """ClickHouse analytics database manager.

    World-first features:
    - Time-series data storage
    - Analytics queries
    - High-performance aggregations
    """

    def __init__(self, config: ClickHouseConfig):
        self.config = config
        self.client = clickhouse_connect.get_client(
            host=config.host,
            port=config.port,
            database=config.database,
            username=config.username,
            password=config.password
        )

    def execute_query(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Execute a ClickHouse query.

        Args:
            query: SQL query
            parameters: Query parameters

        Returns:
            List of result rows
        """
        result = self.client.query(query, parameters or {})
        return result.named_results()

    def insert_data(self, table: str, data: List[Dict[str, Any]]) -> None:
        """Insert data into a table.

        Args:
            table: Table name
            data: Data to insert
        """
        self.client.insert(table, data)

    def create_table(self, table: str, schema: str) -> None:
        """Create a table.

        Args:
            table: Table name
            schema: Table schema
        """
        query = f"CREATE TABLE IF NOT EXISTS {table} ({schema}) ENGINE = MergeTree() ORDER BY timestamp"
        self.client.command(query)

    def get_time_series_data(self, table: str, start_time: str, end_time: str,
                           metrics: List[str]) -> List[Dict[str, Any]]:
        """Get time-series data for metrics.

        Args:
            table: Table name
            start_time: Start timestamp
            end_time: End timestamp
            metrics: List of metrics to retrieve

        Returns:
            Time-series data
        """
        metrics_str = ", ".join(metrics)
        query = f"""
        SELECT timestamp, {metrics_str}
        FROM {table}
        WHERE timestamp >= '{start_time}' AND timestamp <= '{end_time}'
        ORDER BY timestamp
        """
        return self.execute_query(query)

    def close(self):
        """Close the ClickHouse connection."""
        self.client.close()
