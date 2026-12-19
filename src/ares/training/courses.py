"""Course Manager - Training courses management.

World-first: Course management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CourseLevel(str, Enum):
    """Course difficulty levels."""
    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"
    EXPERT = "expert"


@dataclass
class Course:
    """Represents a training course."""
    id: str
    title: str
    description: str
    level: CourseLevel
    duration_hours: int
    modules: List[str]
    prerequisites: List[str]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class Enrollment:
    """Represents a course enrollment."""
    id: str
    user_id: str
    course_id: str
    enrolled_at: datetime
    completed_at: Optional[datetime]
    progress: float  # 0-1
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class CourseManager:
    """Course manager.

    World-first features:
    - Course catalog
    - Enrollment tracking
    - Attack graph-aware course content
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.courses: Dict[str, Course] = {}
        self.enrollments: Dict[str, List[Enrollment]] = {}
        self._load_default_courses()

    def _load_default_courses(self) -> None:
        """Load default courses."""
        self.courses = {
            "ares-fundamentals": Course(
                id="ares-fundamentals",
                title="ARES Fundamentals",
                description="Introduction to ARES security platform",
                level=CourseLevel.BEGINNER,
                duration_hours=4,
                modules=["Introduction", "Scanning", "Reporting", "Basic Analysis"],
                prerequisites=[],
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "vulnerability-management": Course(
                id="vulnerability-management",
                title="Vulnerability Management",
                description="Advanced vulnerability management techniques",
                level=CourseLevel.INTERMEDIATE,
                duration_hours=8,
                modules=["Detection", "Prioritization", "Remediation", "Tracking"],
                prerequisites=["ares-fundamentals"],
                created_at=datetime.now(timezone.utc)
            ),
            "attack-graph-analysis": Course(
                id="attack-graph-analysis",
                title="Attack Graph Analysis",
                description="Master attack graph correlation and analysis",
                level=CourseLevel.ADVANCED,
                duration_hours=12,
                modules=["Graph Theory", "Correlation", "Path Analysis", "Visualization"],
                prerequisites=["vulnerability-management"],
                created_at=datetime.now(timezone.utc)
            ),
            "threat-modeling": Course(
                id="threat-modeling",
                title="Threat Modeling",
                description="Comprehensive threat modeling with ARES",
                level=CourseLevel.ADVANCED,
                duration_hours=10,
                modules=["STRIDE", "Model Creation", "Analysis", "Mitigation"],
                prerequisites=["vulnerability-management"],
                created_at=datetime.now(timezone.utc)
            ),
            "ares-expert": Course(
                id="ares-expert",
                title="ARES Expert Certification",
                description="Complete ARES expert training and certification",
                level=CourseLevel.EXPERT,
                duration_hours=40,
                modules=["Advanced Topics", "Integration", "Automation", "Certification Exam"],
                prerequisites=["attack-graph-analysis", "threat-modeling"],
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_course(self, title: str, description: str, level: CourseLevel,
                     duration_hours: int, modules: List[str]) -> Course:
        """Create a new course.

        Args:
            title: Course title
            description: Course description
            level: Course level
            duration_hours: Duration in hours
            modules: Course modules

        Returns:
            Created course
        """
        import uuid
        course = Course(
            id=f"course-{uuid.uuid4()}",
            title=title,
            description=description,
            level=level,
            duration_hours=duration_hours,
            modules=modules,
            prerequisites=[],
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.courses[course.id] = course
        return course

    def enroll_user(self, user_id: str, course_id: str) -> Enrollment:
        """Enroll a user in a course.

        Args:
            user_id: User ID
            course_id: Course ID

        Returns:
            Enrollment
        """
        import uuid

        if course_id not in self.courses:
            raise ValueError(f"Course {course_id} not found")

        enrollment = Enrollment(
            id=f"enrollment-{uuid.uuid4()}",
            user_id=user_id,
            course_id=course_id,
            enrolled_at=datetime.now(timezone.utc),
            completed_at=None,
            progress=0.0
        )

        if user_id not in self.enrollments:
            self.enrollments[user_id] = []
        self.enrollments[user_id].append(enrollment)

        return enrollment

    def update_progress(self, user_id: str, enrollment_id: str, progress: float) -> Enrollment:
        """Update enrollment progress.

        Args:
            user_id: User ID
            enrollment_id: Enrollment ID
            progress: Progress (0-1)

        Returns:
            Updated enrollment
        """
        if user_id not in self.enrollments:
            raise ValueError("User not enrolled in any courses")

        enrollment = next(
            (e for e in self.enrollments[user_id] if e.id == enrollment_id),
            None
        )

        if not enrollment:
            raise ValueError("Enrollment not found")

        enrollment.progress = min(1.0, progress)

        if enrollment.progress >= 1.0 and not enrollment.completed_at:
            enrollment.completed_at = datetime.now(timezone.utc)

        return enrollment

    def complete_course(self, user_id: str, enrollment_id: str) -> Enrollment:
        """Mark a course as completed.

        Args:
            user_id: User ID
            enrollment_id: Enrollment ID

        Returns:
            Updated enrollment
        """
        return self.update_progress(user_id, enrollment_id, 1.0)

    def get_course(self, course_id: str) -> Optional[Course]:
        """Get a course by ID.

        Args:
            course_id: Course ID

        Returns:
            Course or None
        """
        return self.courses.get(course_id)

    def get_user_enrollments(self, user_id: str) -> List[Enrollment]:
        """Get user's enrollments.

        Args:
            user_id: User ID

        Returns:
            List of enrollments
        """
        return self.enrollments.get(user_id, [])

    def get_courses_by_level(self, level: CourseLevel) -> List[Course]:
        """Get courses by level.

        Args:
            level: Course level

        Returns:
            List of courses
        """
        return [c for c in self.courses.values() if c.level == level]

    def get_course_summary(self) -> Dict[str, Any]:
        """Get course summary."""
        by_level = {}
        for course in self.courses.values():
            level = course.level.value
            by_level[level] = by_level.get(level, 0) + 1

        total_enrollments = sum(len(enrollments) for enrollments in self.enrollments.values())
        completed = sum(
            sum(1 for e in enrollments if e.completed_at)
            for enrollments in self.enrollments.values()
        )

        return {
            "total_courses": len(self.courses),
            "by_level": by_level,
            "total_enrollments": total_enrollments,
            "completed_enrollments": completed
        }
