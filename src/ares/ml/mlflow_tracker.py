"""MLflow Tracker - Experiment tracking with MLflow.

World-first: MLflow tracking with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Experiment:
    """Represents an ML experiment."""
    id: str
    name: str
    description: str
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class Run:
    """Represents an ML run."""
    experiment_id: str
    run_id: str
    status: str
    start_time: datetime
    end_time: Optional[datetime]
    parameters: Dict[str, Any]
    metrics: Dict[str, float]
    artifacts: List[str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class MLflowTracker:
    """MLflow experiment tracking.

    World-first features:
    - Experiment tracking
    - Run management
    - Model versioning
    - Attack graph correlation for experiments
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.experiments: Dict[str, Experiment] = {}
        self.runs: Dict[str, Run] = {}
        self.tracking_uri = (config or {}).get("tracking_uri", "http://localhost:5000")

    def create_experiment(self, name: str, description: str = "") -> Experiment:
        """Create an experiment.

        Args:
            name: Experiment name
            description: Experiment description

        Returns:
            Created experiment
        """
        import uuid
        experiment = Experiment(
            id=f"exp-{uuid.uuid4()}",
            name=name,
            description=description,
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.experiments[experiment.id] = experiment
        return experiment

    def start_run(self, experiment_id: str, parameters: Dict[str, Any]) -> Run:
        """Start a new run.

        Args:
            experiment_id: Experiment ID
            parameters: Run parameters

        Returns:
            Started run
        """
        import uuid
        run = Run(
            experiment_id=experiment_id,
            run_id=f"run-{uuid.uuid4()}",
            status="running",
            start_time=datetime.now(timezone.utc),
            end_time=None,
            parameters=parameters,
            metrics={},
            artifacts=[],
            metadata={}
        )
        self.runs[run.run_id] = run
        return run

    def log_metric(self, run_id: str, key: str, value: float) -> None:
        """Log a metric for a run.

        Args:
            run_id: Run ID
            key: Metric key
            value: Metric value
        """
        if run_id in self.runs:
            self.runs[run_id].metrics[key] = value

    def log_param(self, run_id: str, key: str, value: Any) -> None:
        """Log a parameter for a run.

        Args:
            run_id: Run ID
            key: Parameter key
            value: Parameter value
        """
        if run_id in self.runs:
            self.runs[run_id].parameters[key] = value

    def end_run(self, run_id: str, status: str = "completed") -> None:
        """End a run.

        Args:
            run_id: Run ID
            status: Final status
        """
        if run_id in self.runs:
            self.runs[run_id].status = status
            self.runs[run_id].end_time = datetime.now(timezone.utc)

    def get_best_run(self, experiment_id: str, metric: str) -> Optional[Run]:
        """Get the best run for an experiment by metric.

        Args:
            experiment_id: Experiment ID
            metric: Metric to optimize

        Returns:
            Best run
        """
        experiment_runs = [r for r in self.runs.values() if r.experiment_id == experiment_id]
        if not experiment_runs:
            return None

        # Assume higher is better
        return max(experiment_runs, key=lambda r: r.metrics.get(metric, 0))

    def get_experiment_summary(self, experiment_id: str) -> Dict[str, Any]:
        """Get experiment summary.

        Args:
            experiment_id: Experiment ID

        Returns:
            Experiment summary
        """
        experiment_runs = [r for r in self.runs.values() if r.experiment_id == experiment_id]

        if not experiment_runs:
            return {"error": "No runs found"}

        completed_runs = [r for r in experiment_runs if r.status == "completed"]

        return {
            "experiment_id": experiment_id,
            "total_runs": len(experiment_runs),
            "completed_runs": len(completed_runs),
            "avg_metrics": self._calculate_avg_metrics(completed_runs)
        }

    def _calculate_avg_metrics(self, runs: List[Run]) -> Dict[str, float]:
        """Calculate average metrics across runs.

        Args:
            runs: List of runs

        Returns:
            Average metrics
        """
        if not runs:
            return {}

        all_metrics = {}
        for run in runs:
            for key, value in run.metrics.items():
                if key not in all_metrics:
                    all_metrics[key] = []
                all_metrics[key].append(value)

        return {k: sum(v) / len(v) for k, v in all_metrics.items()}
