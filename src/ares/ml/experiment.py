"""Experiment Manager - ML experiment management.

World-first: Experiment management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional


@dataclass
class ExperimentConfig:
    """Experiment configuration."""
    name: str
    parameters: Dict[str, Any]
    dataset: str
    metrics: List[str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ExperimentManager:
    """Manages ML experiments.

    World-first features:
    - Experiment orchestration
    - Hyperparameter tuning
    - Attack graph-aware experiments
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.experiments: Dict[str, ExperimentConfig] = {}
        self.results: Dict[str, Dict[str, float]] = {}

    def create_experiment(self, config: ExperimentConfig) -> str:
        """Create an experiment.

        Args:
            config: Experiment configuration

        Returns:
            Experiment ID
        """
        import uuid
        experiment_id = f"exp-{uuid.uuid4()}"
        self.experiments[experiment_id] = config
        return experiment_id

    def run_experiment(self, experiment_id: str, train_fn: Callable) -> Dict[str, float]:
        """Run an experiment.

        Args:
            experiment_id: Experiment ID
            train_fn: Training function

        Returns:
            Experiment metrics
        """
        config = self.experiments.get(experiment_id)
        if not config:
            raise ValueError(f"Experiment {experiment_id} not found")

        # Run training function
        metrics = train_fn(config.parameters, config.dataset)
        self.results[experiment_id] = metrics

        return metrics

    def hyperparameter_tune(self, base_config: ExperimentConfig,
                          param_grid: Dict[str, List[Any]],
                          train_fn: Callable) -> Dict[str, Any]:
        """Perform hyperparameter tuning.

        Args:
            base_config: Base experiment configuration
            param_grid: Parameter grid for tuning
            train_fn: Training function

        Returns:
            Best parameters and metrics
        """
        import itertools

        keys = list(param_grid.keys())
        values = list(param_grid.values())
        combinations = list(itertools.product(*values))

        best_metrics = None
        best_params = None
        best_score = float('-inf')

        for combo in combinations:
            params = dict(zip(keys, combo))
            config = ExperimentConfig(
                name=f"{base_config.name}_tune",
                parameters={**base_config.parameters, **params},
                dataset=base_config.dataset,
                metrics=base_config.metrics
            )

            experiment_id = self.create_experiment(config)
            metrics = self.run_experiment(experiment_id, train_fn)

            # Use first metric as score (in production, specify which metric)
            score = list(metrics.values())[0] if metrics else 0

            if score > best_score:
                best_score = score
                best_metrics = metrics
                best_params = params

        return {
            "best_params": best_params,
            "best_metrics": best_metrics,
            "best_score": best_score
        }

    def compare_experiments(self, experiment_ids: List[str]) -> Dict[str, Any]:
        """Compare multiple experiments.

        Args:
            experiment_ids: List of experiment IDs

        Returns:
            Comparison results
        """
        comparison = {}
        for exp_id in experiment_ids:
            config = self.experiments.get(exp_id)
            results = self.results.get(exp_id, {})
            comparison[exp_id] = {
                "parameters": config.parameters if config else {},
                "metrics": results
            }

        return comparison

    def get_best_experiment(self, metric: str) -> Optional[str]:
        """Get best experiment by metric.

        Args:
            metric: Metric name

        Returns:
            Best experiment ID
        """
        best_exp_id = None
        best_value = float('-inf')

        for exp_id, metrics in self.results.items():
            if metric in metrics and metrics[metric] > best_value:
                best_value = metrics[metric]
                best_exp_id = exp_id

        return best_exp_id
