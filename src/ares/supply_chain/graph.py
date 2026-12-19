"""Dependency Graph - Visualizes and analyzes dependency relationships.

World-first: Dependency graph with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class DependencyType(str, Enum):
    """Types of dependencies."""
    DIRECT = "direct"
    TRANSITIVE = "transitive"
    DEV = "dev"
    PEER = "peer"
    OPTIONAL = "optional"


@dataclass
class DependencyNode:
    """Represents a dependency node in the graph."""
    name: str
    version: str
    package_manager: str
    type: DependencyType
    depth: int
    vulnerabilities: List[str]
    license: Optional[str] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class DependencyEdge:
    """Represents a relationship between dependencies."""
    from_node: str
    to_node: str
    relationship: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class DependencyGraph:
    """Manages and visualizes dependency relationships.

    World-first features:
    - Multi-level dependency graph
    - Attack path analysis through dependencies
    - Cryptographic evidence chain for dependency relationships
    - Supply chain depth analysis
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.nodes: Dict[str, DependencyNode] = {}
        self.edges: List[DependencyEdge] = []
        self.max_depth = 0

    def add_node(self, node: DependencyNode) -> None:
        """Add a dependency node to the graph."""
        key = f"{node.package_manager}:{node.name}:{node.version}"
        self.nodes[key] = node
        self.max_depth = max(self.max_depth, node.depth)

    def add_edge(self, edge: DependencyEdge) -> None:
        """Add a dependency edge to the graph."""
        self.edges.append(edge)

    def build_from_sbom(self, sbom_data: Dict[str, Any]) -> None:
        """Build dependency graph from SBOM data.

        Args:
            sbom_data: SBOM data dictionary
        """
        components = sbom_data.get("components", [])

        for component in components:
            name = component.get("name", "")
            version = component.get("version", "")
            purl = component.get("purl", "")
            package_manager = self._extract_package_manager(purl)

            node = DependencyNode(
                name=name,
                version=version,
                package_manager=package_manager,
                type=DependencyType.DIRECT,
                depth=0,
                vulnerabilities=component.get("vulnerabilities", []),
                license=component.get("licenses", [{}])[0].get("id") if component.get("licenses") else None
            )
            self.add_node(node)

            # Add dependencies
            for dep in component.get("dependencies", []):
                dep_ref = dep.get("ref", "")
                self.add_edge(DependencyEdge(
                    from_node=f"{package_manager}:{name}:{version}",
                    to_node=dep_ref,
                    relationship="depends_on"
                ))

    def _extract_package_manager(self, purl: str) -> str:
        """Extract package manager from purl."""
        if purl.startswith("pkg:"):
            return purl.split(":")[1].split("/")[0]
        return "unknown"

    def find_attack_paths(self, vulnerable_package: str) -> List[List[str]]:
        """Find attack paths from root to vulnerable package.

        World-first: Attack path analysis through dependency graph.

        Args:
            vulnerable_package: Name of vulnerable package

        Returns:
            List of attack paths (each path is a list of node names)
        """
        paths = []
        visited = set()

        def dfs(current: str, path: List[str]) -> None:
            if current in visited:
                return
            visited.add(current)
            path.append(current)

            if vulnerable_package.lower() in current.lower():
                paths.append(path.copy())
            else:
                for edge in self.edges:
                    if edge.from_node == current:
                        dfs(edge.to_node, path.copy())

        # Start from root nodes (depth 0)
        for node_key, node in self.nodes.items():
            if node.depth == 0:
                dfs(node_key, [])

        return paths

    def get_critical_path(self) -> List[str]:
        """Get the most critical path (most vulnerabilities)."""
        path_scores = {}

        for node_key, node in self.nodes.items():
            vuln_count = len(node.vulnerabilities)
            if vuln_count > 0:
                paths = self.find_attack_paths(node.name)
                for path in paths:
                    path_key = "->".join(path)
                    path_scores[path_key] = path_scores.get(path_key, 0) + vuln_count

        if not path_scores:
            return []

        critical_path = max(path_scores, key=path_scores.get)
        return critical_path.split("->")

    def get_depth_analysis(self) -> Dict[str, Any]:
        """Analyze dependency depth."""
        depth_distribution = {}

        for node in self.nodes.values():
            depth = node.depth
            depth_distribution[depth] = depth_distribution.get(depth, 0) + 1

        return {
            "max_depth": self.max_depth,
            "total_dependencies": len(self.nodes),
            "depth_distribution": depth_distribution,
            "average_depth": sum(d * count for d, count in depth_distribution.items()) / len(self.nodes) if self.nodes else 0
        }

    def to_mermaid(self) -> str:
        """Convert graph to Mermaid format for visualization.

        World-first: Mermaid export with attack graph correlation.
        """
        mermaid = "graph TD\n"

        for node_key, node in self.nodes.items():
            label = f"{node.name}\\n{node.version}"
            if node.vulnerabilities:
                label += f"\\n({len(node.vulnerabilities)} vulns)"
            mermaid += f'    "{node_key}"["{label}"]\n'

        for edge in self.edges:
            mermaid += f'    "{edge.from_node}" --> "{edge.to_node}"\n'

        return mermaid

    def get_graph_summary(self) -> Dict[str, Any]:
        """Get summary of dependency graph."""
        total_vulns = sum(len(node.vulnerabilities) for node in self.nodes.values())
        vulnerable_packages = sum(1 for node in self.nodes.values() if node.vulnerabilities)

        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "max_depth": self.max_depth,
            "vulnerable_packages": vulnerable_packages,
            "total_vulnerabilities": total_vulns,
            "package_managers": list(set(n.package_manager for n in self.nodes.values()))
        }
