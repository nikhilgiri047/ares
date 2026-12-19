"""Integration tests for ML workflow."""

import pytest
from src.ares.ml.mlflow_tracker import MLflowTracker
from src.ares.ml.feature_store import FeatureStore
from src.ares.ml.model_serving import ModelServer
from src.ares.ml.experiment import ExperimentManager, ExperimentConfig


@pytest.fixture
def mlflow_tracker():
    """MLflow tracker fixture."""
    return MLflowTracker()


@pytest.fixture
def feature_store():
    """Feature store fixture."""
    return FeatureStore()


@pytest.fixture
def model_server():
    """Model server fixture."""
    return ModelServer()


@pytest.fixture
def experiment_manager():
    """Experiment manager fixture."""
    return ExperimentManager()


def test_ml_experiment_workflow(mlflow_tracker, feature_store, experiment_manager):
    """Test ML experiment workflow."""
    experiment = mlflow_tracker.create_experiment(
        name="vulnerability-detection",
        description="Test vulnerability detection model",
    )
    run = mlflow_tracker.start_run(experiment_id=experiment.id, parameters={"lr": 0.001})
    mlflow_tracker.log_metric(run.run_id, "accuracy", 0.95)
    mlflow_tracker.log_metric(run.run_id, "precision", 0.92)
    mlflow_tracker.end_run(run.run_id)

    feature = feature_store.define_feature(
        name="code_complexity",
        dtype="numerical",
        description="Code complexity metric",
    )
    feature_view = feature_store.create_feature_view(
        name="vulnerability_features",
        feature_names=[feature.name],
        source="scan_findings",
        ttl_seconds=3600,
    )
    assert feature_view.features[0].name == "code_complexity"
    feature_store.write_features("scan-1", {"code_complexity": 0.8})
    assert feature_store.get_features("scan-1", ["code_complexity"])["code_complexity"] == 0.8

    config = ExperimentConfig(
        name="test-experiment",
        parameters={"learning_rate": 0.001, "batch_size": 32},
        dataset="scan_findings",
        metrics=["accuracy"],
    )
    experiment_id = experiment_manager.create_experiment(config)
    metrics = experiment_manager.run_experiment(
        experiment_id,
        lambda params, dataset: {"accuracy": 0.9},
    )
    assert metrics["accuracy"] == 0.9
    assert experiment_manager.get_best_experiment("accuracy") == experiment_id


def test_model_serving_workflow(model_server):
    """Test model serving workflow."""
    model_version = model_server.register_model(
        name="vulnerability-detector",
        version="1.0.0",
        model_type="classifier",
        model_data=None,
        metrics={"accuracy": 0.9},
    )
    assert model_server.set_active_model("vulnerability-detector", model_version.version) is True

    prediction = model_server.predict(
        model_name="vulnerability-detector",
        features={"code_complexity": 0.8, "line_count": 100},
    )
    assert prediction is not None
    assert "prediction" in prediction
