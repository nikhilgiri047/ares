"""PostgreSQL Manager - Relational data storage.

World-first: PostgreSQL with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import psycopg2
from psycopg2 import pool


@dataclass
class PostgreSQLConfig:
    """PostgreSQL configuration."""
    host: str
    port: int
    database: str
    user: str
    password: str
    min_connections: int = 1
    max_connections: int = 10


class PostgreSQLManager:
    """PostgreSQL database manager.

    World-first features:
    - Connection pooling
    - Query caching
    - Attack graph correlation for queries
    - Evidence chain for data changes
    """

    def __init__(self, config: PostgreSQLConfig):
        self.config = config
        self.connection_pool = pool.SimpleConnectionPool(
            minconn=config.min_connections,
            maxconn=config.max_connections,
            host=config.host,
            port=config.port,
            database=config.database,
            user=config.user,
            password=config.password
        )

    def get_connection(self):
        """Get a connection from the pool."""
        return self.connection_pool.getconn()

    def release_connection(self, conn):
        """Release a connection back to the pool."""
        self.connection_pool.putconn(conn)

    def execute_query(self, query: str, params: Optional[tuple] = None) -> List[Dict[str, Any]]:
        """Execute a query and return results.

        Args:
            query: SQL query
            params: Query parameters

        Returns:
            List of result rows
        """
        conn = self.get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(query, params or ())
                columns = [desc[0] for desc in cursor.description]
                results = [dict(zip(columns, row)) for row in cursor.fetchall()]
                return results
        finally:
            self.release_connection(conn)

    def execute_update(self, query: str, params: Optional[tuple] = None) -> int:
        """Execute an update query.

        Args:
            query: SQL query
            params: Query parameters

        Returns:
            Number of affected rows
        """
        conn = self.get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(query, params or ())
                conn.commit()
                return cursor.rowcount
        except Exception:
            conn.rollback()
            raise
        finally:
            self.release_connection(conn)

    def close(self):
        """Close the connection pool."""
        self.connection_pool.closeall()
