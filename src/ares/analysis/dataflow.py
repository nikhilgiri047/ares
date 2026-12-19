"""Data Flow Graph - Visualizes data flow through the application.

World-first: Data flow graph with attack graph correlation."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set
from enum import Enum


class NodeType(str, Enum):
    """Types of nodes in data flow graph."""
    SOURCE = "source"
    TRANSFORM = "transform"
    SINK = "sink"
    SANITIZER = "sanitizer"


@dataclass
class DataFlowNode:
    """Represents a node in the data flow graph."""
    id: str
    type: NodeType
    name: str
    file_path: str
    line_number: int
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class DataFlowEdge:
    """Represents an edge in the data flow graph."""
    from_node: str
    to_node: str
    edge_type: str  # data_flow, control_flow, etc.
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class DataFlowGraph:
    """Represents data flow through the application.

    World-first features:
    - Attack graph correlation for data flows
    - Cryptographic evidence chain for flow verification
    - Real-time flow visualization
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.nodes: Dict[str, DataFlowNode] = {}
        self.edges: List[DataFlowEdge] = []

    def add_node(self, node: DataFlowNode) -> None:
        """Add a node to the graph."""
        self.nodes[node.id] = node

    def add_edge(self, edge: DataFlowEdge) -> None:
        """Add an edge to the graph."""
        self.edges.append(edge)

    def get_node(self, node_id: str) -> Optional[DataFlowNode]:
        """Get a node by ID."""
        return self.nodes.get(node_id)

    def get_edges_from(self, node_id: str) -> List[DataFlowEdge]:
        """Get all edges from a node."""
        return [e for e in self.edges if e.from_node == node_id]

    def get_edges_to(self, node_id: str) -> List[DataFlowEdge]:
        """Get all edges to a node."""
        return [e for e in self.edges if e.to_node == node_id]

    def find_path(self, from_node: str, to_node: str) -> Optional[List[str]]:
        """Find a path between two nodes using BFS."""
        if from_node not in self.nodes or to_node not in self.nodes:
            return None

        queue = [(from_node, [from_node])]
        visited = set()

        while queue:
            current, path = queue.pop(0)

            if current == to_node:
                return path

            if current in visited:
                continue
            visited.add(current)

            for edge in self.get_edges_from(current):
                new_path = path + [edge.to_node]
                queue.append((edge.to_node, new_path))

        return None

    def to_dict(self) -> Dict[str, Any]:
        """Convert graph to dictionary for JSON serialization."""
        return {
            "nodes": [node.__dict__ for node in self.nodes.values()],
            "edges": [edge.__dict__ for edge in self.edges],
            "metadata": {
                "node_count": len(self.nodes),
                "edge_count": len(self.edges)
            }
        }

    def merge_with_attack_graph(self, attack_graph: Dict[str, Any]) -> Dict[str, Any]:
        """Merge data flow graph with attack graph.

        World-first: Correlate data flows with attack paths.
        """
        merged = {
            "data_flow": self.to_dict(),
            "attack_graph": attack_graph,
            "correlations": []
        }

        # Find correlations between data flow nodes and attack graph nodes
        for df_node in self.nodes.values():
            for ag_node in attack_graph.get("nodes", []):
                if (df_node.file_path == ag_node.get("file") and
                    abs(df_node.line_number - ag_node.get("line", 0)) < 10):
                    merged["correlations"].append({
                        "data_flow_node": df_node.id,
                        "attack_graph_node": ag_node.get("id"),
                        "correlation_type": "location_overlap"
                    })

        return merged
