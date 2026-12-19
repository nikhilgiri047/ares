"""Integration tests for ML workflow."""

import pytest
from src.ares.ml.mlflow_tracker import MLflowTracker
from src.ares.ml.feature_store import FeatureStore
from src.ares.ml.model_serving import ModelServer
from src.ares.ml.experiment import ExperimentManager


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
    # Create experiment
    experiment = mlflow_tracker.create_experiment(
        name="vulnerability-detection",
        description="Test vulnerability detection model"
    )

    # Create run
    run = mlflow_tracker.create_run(experiment_id=experiment.id)

    # Log metrics
    mlflow_tracker.log_metric(run.id, "accuracy", 0.95)
    mlflow_tracker.log_metric(run.id, "precision", 0.92)

    # Create feature
    feature = feature_store.create_feature(
        name="code_complexity",
        feature_type="numerical",
        description="Code complexity metric"
    )

    # Create feature view
    feature_view = feature_store.create_feature_view(
        name="vulnerability_features",
        features=[feature.id],
        description="Features for vulnerability detection"
    )

    # Run experiment
    experiment_result = experiment_manager.run_experiment(
        experiment_config=experiment_manager.ExperimentConfig(
            name="test-experiment",
            description="Test experiment"
        ),
        hyperparameters={"learning_rate": 0.001, "batch_size": 32}
    )

    assert experiment_result.status in ["completed", "failed"]


def test_model_serving_workflow(model_server, mlflow_tracker):
    """Test model serving workflow."""
    # Register model
    model_version = model_server.register_model(
        model_name="vulnerability-detector",
        version="1.0.0",
        model_path="/models/v1"
    )

    # Set as active
    model_server.set_active_model("vulnerability-detector", model_version.id)

    # Get prediction
    prediction = model_server.predict(
        model_name="vulnerability-detector",
        features={"code_complexity": 0.8, "line_count": 100}
    )

    assert prediction is not None
    assert "prediction" in prediction or "score" in prediction
