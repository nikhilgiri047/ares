"""Unit tests for Attack Graph module."""

import pytest
from src.ares.attack_graph.engine import AttackGraphEngine, GraphNode, GraphEdge


def test_graph_node_creation():
    """Test graph node creation."""
    node = GraphNode(
        id="node-1",
        type="vulnerability",
        severity="high"
    )
    assert node.id == "node-1"
    assert node.type == "vulnerability"
    assert node.severity == "high"


def test_graph_edge_creation():
    """Test graph edge creation."""
    edge = GraphEdge(
        from_node="node-1",
        to_node="node-2",
        relationship="exploits"
    )
    assert edge.from_node == "node-1"
    assert edge.to_node == "node-2"
    assert edge.relationship == "exploits"


def test_attack_graph_engine_initialization():
    """Test attack graph engine initialization."""
    engine = AttackGraphEngine()
    assert engine is not None
    assert len(engine.nodes) == 0
    assert len(engine.edges) == 0


def test_add_node():
    """Test adding a node to the graph."""
    engine = AttackGraphEngine()
    node = GraphNode(id="node-1", type="vulnerability", severity="high")
    engine.add_node(node)
    assert len(engine.nodes) == 1
