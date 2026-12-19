"""Unit tests for MLflow Tracker module."""

from src.ares.ml.mlflow_tracker import MLflowTracker


def test_mlflow_tracker_initialization():
    """Test MLflow tracker initialization."""
    tracker = MLflowTracker()
    assert tracker is not None
    assert tracker.tracking_uri.startswith("http")


def test_create_experiment():
    """Test creating an experiment."""
    tracker = MLflowTracker()
    experiment = tracker.create_experiment(
        name="test-experiment",
        description="Test experiment",
    )
    assert experiment.name == "test-experiment"
    assert experiment.description == "Test experiment"


def test_create_run():
    """Test creating a run and logging metrics."""
    tracker = MLflowTracker()
    experiment = tracker.create_experiment(name="test", description="test")
    run = tracker.start_run(experiment_id=experiment.id, parameters={"lr": 0.01})
    assert run.experiment_id == experiment.id
    assert run.status == "running"

    tracker.log_metric(run.run_id, "accuracy", 0.91)
    tracker.end_run(run.run_id)
    assert run.status == "completed"
    assert run.metrics["accuracy"] == 0.91
    assert tracker.get_best_run(experiment.id, "accuracy").run_id == run.run_id
