"""Progress Tracker - Track learning progress.

World-first: Progress tracking with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class LearningPath:
    """Represents a learning path."""
    id: str
    name: str
    description: str
    course_ids: List[str]
    estimated_hours: int
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserProgress:
    """Represents user learning progress."""
    user_id: str
    completed_courses: List[str]
    in_progress_courses: Dict[str, float]  # course_id -> progress
    total_xp: int
    learning_hours: float
    last_activity: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ProgressTracker:
    """Progress tracker.

    World-first features:
    - Learning paths
    - Progress tracking
    - Attack graph-aware progress
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.learning_paths: Dict[str, LearningPath] = {}
        self.user_progress: Dict[str, UserProgress] = {}
        self._load_default_paths()

    def _load_default_paths(self) -> None:
        """Load default learning paths."""
        self.learning_paths = {
            "security-analyst": LearningPath(
                id="security-analyst",
                name="Security Analyst Path",
                description="Path to become a security analyst",
                course_ids=["ares-fundamentals", "vulnerability-management"],
                estimated_hours=12,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "threat-analyst": LearningPath(
                id="threat-analyst",
                name="Threat Analyst Path",
                description="Path to become a threat analyst",
                course_ids=["ares-fundamentals", "vulnerability-management", "threat-modeling"],
                estimated_hours=22,
                created_at=datetime.now(timezone.utc)
            ),
            "ares-expert": LearningPath(
                id="ares-expert",
                name="ARES Expert Path",
                description="Complete path to ARES expert",
                course_ids=["ares-fundamentals", "vulnerability-management", "attack-graph-analysis", "threat-modeling", "ares-expert"],
                estimated_hours=74,
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_learning_path(self, name: str, description: str, course_ids: List[str],
                           estimated_hours: int) -> LearningPath:
        """Create a learning path.

        Args:
            name: Path name
            description: Description
            course_ids: Course IDs
            estimated_hours: Estimated hours

        Returns:
            Created learning path
        """
        import uuid
        path = LearningPath(
            id=f"path-{uuid.uuid4()}",
            name=name,
            description=description,
            course_ids=course_ids,
            estimated_hours=estimated_hours,
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.learning_paths[path.id] = path
        return path

    def update_course_progress(self, user_id: str, course_id: str, progress: float) -> None:
        """Update course progress for a user.

        Args:
            user_id: User ID
            course_id: Course ID
            progress: Progress (0-1)
        """
        if user_id not in self.user_progress:
            self.user_progress[user_id] = UserProgress(
                user_id=user_id,
                completed_courses=[],
                in_progress_courses={},
                total_xp=0,
                learning_hours=0.0,
                last_activity=datetime.now(timezone.utc)
            )

        user_prog = self.user_progress[user_id]
        user_prog.last_activity = datetime.now(timezone.utc)

        if progress >= 1.0:
            if course_id not in user_prog.completed_courses:
                user_prog.completed_courses.append(course_id)
            if course_id in user_prog.in_progress_courses:
                del user_prog.in_progress_courses[course_id]
            user_prog.total_xp += 100  # XP for completing a course
        else:
            user_prog.in_progress_courses[course_id] = progress

    def add_learning_hours(self, user_id: str, hours: float) -> None:
        """Add learning hours for a user.

        Args:
            user_id: User ID
            hours: Hours to add
        """
        if user_id not in self.user_progress:
            self.user_progress[user_id] = UserProgress(
                user_id=user_id,
                completed_courses=[],
                in_progress_courses={},
                total_xp=0,
                learning_hours=0.0,
                last_activity=datetime.now(timezone.utc)
            )

        self.user_progress[user_id].learning_hours += hours
        self.user_progress[user_id].last_activity = datetime.now(timezone.utc)

    def get_user_progress(self, user_id: str) -> Optional[UserProgress]:
        """Get user progress.

        Args:
            user_id: User ID

        Returns:
            User progress or None
        """
        return self.user_progress.get(user_id)

    def get_path_progress(self, user_id: str, path_id: str) -> float:
        """Get progress on a learning path.

        Args:
            user_id: User ID
            path_id: Path ID

        Returns:
            Progress (0-1)
        """
        path = self.learning_paths.get(path_id)
        if not path:
            return 0.0

        user_prog = self.user_progress.get(user_id)
        if not user_prog:
            return 0.0

        completed = sum(1 for course_id in path.course_ids if course_id in user_prog.completed_courses)
        return completed / len(path.course_ids) if path.course_ids else 0.0

    def get_learning_path(self, path_id: str) -> Optional[LearningPath]:
        """Get a learning path by ID.

        Args:
            path_id: Path ID

        Returns:
            Learning path or None
        """
        return self.learning_paths.get(path_id)

    def get_progress_summary(self) -> Dict[str, Any]:
        """Get progress summary."""
        if not self.user_progress:
            return {"total_users": 0, "total_xp": 0, "total_hours": 0}

        total_xp = sum(p.total_xp for p in self.user_progress.values())
        total_hours = sum(p.learning_hours for p in self.user_progress.values())
        avg_courses = sum(len(p.completed_courses) for p in self.user_progress.values()) / len(self.user_progress)

        return {
            "total_users": len(self.user_progress),
            "total_xp": total_xp,
            "total_learning_hours": total_hours,
            "average_courses_completed": avg_courses
        }
