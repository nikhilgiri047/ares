"""Unit tests for MLflow Tracker module."""

import pytest
from src.ares.ml.mlflow_tracker import MLflowTracker, Experiment, Run


def test_mlflow_tracker_initialization():
    """Test MLflow tracker initialization."""
    tracker = MLflowTracker()
    assert tracker is not None


def test_create_experiment():
    """Test creating an experiment."""
    tracker = MLflowTracker()
    experiment = tracker.create_experiment(
        name="test-experiment",
        description="Test experiment"
    )
    assert experiment.name == "test-experiment"
    assert experiment.description == "Test experiment"


def test_create_run():
    """Test creating a run."""
    tracker = MLflowTracker()
    experiment = tracker.create_experiment(name="test", description="test")
    run = tracker.create_run(experiment_id=experiment.id)
    assert run.experiment_id == experiment.id
    assert run.status == "running"
