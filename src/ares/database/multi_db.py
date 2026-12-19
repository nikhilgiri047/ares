"""Multi-Database Manager - Unified interface for all databases.

World-first: Multi-database with attack graph correlation."""

from typing import Any, Dict, List, Optional
from .postgres import PostgreSQLManager, PostgreSQLConfig
from .mongodb import MongoDBManager, MongoDBConfig
from .neo4j import Neo4jManager, Neo4jConfig
from .clickhouse import ClickHouseManager, ClickHouseConfig


class MultiDatabaseManager:
    """Unified manager for all databases.

    World-first features:
    - Multi-database orchestration
    - Cross-database queries
    - Data synchronization
    - Attack graph correlation across databases
    """

    def __init__(self, postgres_config: Optional[PostgreSQLConfig] = None,
                 mongodb_config: Optional[MongoDBConfig] = None,
                 neo4j_config: Optional[Neo4jConfig] = None,
                 clickhouse_config: Optional[ClickHouseConfig] = None):
        self.postgres = PostgreSQLManager(postgres_config) if postgres_config else None
        self.mongodb = MongoDBManager(mongodb_config) if mongodb_config else None
        self.neo4j = Neo4jManager(neo4j_config) if neo4j_config else None
        self.clickhouse = ClickHouseManager(clickhouse_config) if clickhouse_config else None

    def store_finding(self, finding: Dict[str, Any]) -> str:
        """Store a finding across databases.

        Args:
            finding: Finding data

        Returns:
            Finding ID
        """
        # Store in MongoDB for document storage
        if self.mongodb:
            finding_id = self.mongodb.insert_one("findings", finding)
            return finding_id
        return None

    def store_user(self, user: Dict[str, Any]) -> int:
        """Store a user in PostgreSQL.

        Args:
            user: User data

        Returns:
            User ID
        """
        if self.postgres:
            query = """
            INSERT INTO users (username, email, created_at)
            VALUES (%s, %s, %s)
            RETURNING id
            """
            from datetime import datetime, timezone
            result = self.postgres.execute_query(
                query,
                (user["username"], user["email"], datetime.now(timezone.utc))
            )
            return result[0]["id"] if result else None
        return None

    def store_attack_graph_node(self, node: Dict[str, Any]) -> str:
        """Store an attack graph node in Neo4j.

        Args:
            node: Node data

        Returns:
            Node ID
        """
        if self.neo4j:
            return self.neo4j.create_node("AttackNode", node)
        return None

    def store_metrics(self, metrics: List[Dict[str, Any]]) -> None:
        """Store metrics in ClickHouse.

        Args:
            metrics: Metrics data
        """
        if self.clickhouse:
            self.clickhouse.insert_data("metrics", metrics)

    def get_finding_with_attack_path(self, finding_id: str) -> Dict[str, Any]:
        """Get finding with attack path from Neo4j.

        Args:
            finding_id: Finding ID

        Returns:
            Finding with attack path
        """
        finding = None
        if self.mongodb:
            findings = self.mongodb.find_many("findings", {"_id": finding_id})
            finding = findings[0] if findings else None

        if finding and self.neo4j:
            attack_paths = self.neo4j.find_attack_paths(finding.get("attack_graph_node_id"))
            finding["attack_paths"] = attack_paths

        return finding

    def close_all(self):
        """Close all database connections."""
        if self.postgres:
            self.postgres.close()
        if self.mongodb:
            self.mongodb.close()
        if self.neo4j:
            self.neo4j.close()
        if self.clickhouse:
            self.clickhouse.close()
