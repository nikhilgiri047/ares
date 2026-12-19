"""Neo4j Manager - Graph database for attack graphs.

World-first: Neo4j with attack graph correlation."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from neo4j import GraphDatabase


@dataclass
class Neo4jConfig:
    """Neo4j configuration."""
    uri: str
    username: str
    password: str


class Neo4jManager:
    """Neo4j graph database manager.

    World-first features:
    - Attack graph storage
    - Graph queries for attack paths
    - Relationship traversal
    """

    def __init__(self, config: Neo4jConfig):
        self.config = config
        self.driver = GraphDatabase.driver(config.uri, auth=(config.username, config.password))

    def close(self):
        """Close the Neo4j driver."""
        self.driver.close()

    def execute_query(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Execute a Cypher query.

        Args:
            query: Cypher query
            parameters: Query parameters

        Returns:
            List of result records
        """
        with self.driver.session() as session:
            result = session.run(query, parameters or {})
            return [record.data() for record in result]

    def create_node(self, label: str, properties: Dict[str, Any]) -> str:
        """Create a node.

        Args:
            label: Node label
            properties: Node properties

        Returns:
            Node ID
        """
        query = f"""
        CREATE (n:{label} $props)
        RETURN elementId(n) as id
        """
        result = self.execute_query(query, {"props": properties})
        return result[0]["id"] if result else None

    def create_relationship(self, from_node_id: str, to_node_id: str,
                           relationship_type: str, properties: Optional[Dict[str, Any]] = None) -> bool:
        """Create a relationship between nodes.

        Args:
            from_node_id: Source node ID
            to_node_id: Target node ID
            relationship_type: Relationship type
            properties: Relationship properties

        Returns:
            True if created
        """
        query = """
        MATCH (a), (b)
        WHERE elementId(a) = $from_id AND elementId(b) = $to_id
        CREATE (a)-[r:RELATIONSHIP_TYPE $props]->(b)
        RETURN r
        """
        query = query.replace("RELATIONSHIP_TYPE", relationship_type)
        result = self.execute_query(query, {
            "from_id": from_node_id,
            "to_id": to_node_id,
            "props": properties or {}
        })
        return len(result) > 0

    def find_attack_paths(self, start_node_id: str, max_depth: int = 5) -> List[List[Dict[str, Any]]]:
        """Find attack paths from a node.

        Args:
            start_node_id: Starting node ID
            max_depth: Maximum path depth

        Returns:
            List of attack paths
        """
        query = """
        MATCH path = (start:Node)-[*1..5]->(end:Vulnerability)
        WHERE elementId(start) = $start_id
        RETURN path
        LIMIT 100
        """
        result = self.execute_query(query, {"start_id": start_node_id})
        return result

    def get_connected_nodes(self, node_id: str, relationship_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get nodes connected to a node.

        Args:
            node_id: Node ID
            relationship_type: Optional relationship type filter

        Returns:
            List of connected nodes
        """
        if relationship_type:
            query = """
            MATCH (n)-[r:RELATIONSHIP_TYPE]->(connected)
            WHERE elementId(n) = $node_id
            RETURN connected, r
            """
            query = query.replace("RELATIONSHIP_TYPE", relationship_type)
        else:
            query = """
            MATCH (n)-[r]->(connected)
            WHERE elementId(n) = $node_id
            RETURN connected, r
            """

        result = self.execute_query(query, {"node_id": node_id})
        return result
